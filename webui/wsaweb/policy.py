"""Filter policy (/etc/wsa/filter.toml): read it, change the groups, write it back safely.

A save is checked by the filter itself (`wsa-dns check`) before it replaces the live file, the old file is
kept as filter.toml.bak, the filter reloads, and the change is written to the admin log.
Comments in the file are not kept (the file says so at the top); settings the UI does not show are.
"""
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import tomllib

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import admin_user, current_user
from .status import lists as downloaded_lists

FILTER = os.environ.get("WSA_FILTER", "/etc/wsa/filter.toml")
DNS_BIN = os.environ.get("WSA_DNS_BIN", "/usr/local/sbin/wsa-dns")
RELOAD = os.environ.get("WSA_RELOAD", "systemctl reload wsa-dns").split()
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")

router = APIRouter(prefix="/api/policy")
_LOCK = threading.Lock()

GROUP_KEYS = ("name", "subnets", "block_categories", "allow", "deny", "safe_search", "strip_ech",
              "bypass_canaries", "block_doh", "quic", "ad_groups", "device_names", "app_except", "schedule",
              "limit", "category_actions", "kind", "allow_only", "audit", "captive")
ACTIONS = ("block", "warn", "monitor")   # a category's own action (the filter's policy::Act)
# Security categories (the filter's policy::HARD): always blocked, a schedule cannot allow them.
HARD = ("malware", "phishing", "cryptojacking", "threats", "deny-list", "doh")
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
HEADER = ("# Filter settings. Managed by the web interface: comments here are not kept when it saves.\n"
          "# Hand edits are fine; after editing: systemctl reload wsa-dns\n")


_MODE_LINE = re.compile(rb"(?m)^(audit|warn|audit_overrides)\s*=\s*(true|false)[ \t]*\r?\n")


def _read() -> tuple[dict, str]:
    try:
        with open(FILTER, "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        raise HTTPException(503, "The filter settings file is missing.")
    try:
        # the mode switch (audit / warn lines) is left out of the version: a save made on a page loaded before the
        # mode changed keeps the new mode (save_policy keeps it), so it is not "changed somewhere else"
        # (only the box-wide lines at the top: a group's own audit line is a change like any other)
        i = 0 if raw.startswith(b"[") else raw.find(b"\n[") + 1
        head, rest = (raw, b"") if i == 0 and not raw.startswith(b"[") else (raw[:i], raw[i:])
        return tomllib.loads(raw.decode()), hashlib.sha256(_MODE_LINE.sub(b"", head) + rest).hexdigest()[:16]
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise HTTPException(500, f"The filter settings file is not valid: {e}")


# ---- TOML output (only the shapes this file uses: scalars, string lists, arrays of tables) ----
def _val(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v)  # JSON strings are valid TOML basic strings
    if isinstance(v, list):
        return "[" + ", ".join(_val(x) for x in v) + "]"
    raise ValueError(f"cannot write {type(v).__name__}")


def dumps(cfg: dict) -> str:
    out = [HEADER]
    for k, v in cfg.items():
        if not isinstance(v, (list, dict)) or (isinstance(v, list) and not (v and isinstance(v[0], dict))):
            out.append(f"{k} = {_val(v)}\n")
    for k, v in cfg.items():
        if isinstance(v, list) and v and isinstance(v[0], dict):
            for table in v:
                out.append(f"\n[[{k}]]\n")
                subs = []
                for tk, tv in table.items():
                    if isinstance(tv, list) and tv and isinstance(tv[0], dict):
                        subs.append((tk, tv))
                    elif not (isinstance(tv, list) and not tv and tk in SUB_TABLES):
                        out.append(f"{tk} = {_val(tv)}\n")
                for tk, tv in subs:   # [[group.schedule]] after the group's own keys
                    for sub in tv:
                        out.append(f"\n[[{k}.{tk}]]\n")
                        out.extend(f"{sk} = {_val(sv)}\n" for sk, sv in sub.items())
    return "".join(out)


SUB_TABLES = ("schedule", "limit")   # an empty one is left out (TOML has no way to write an empty array of tables)


# ---- request model and checks ----
class Schedule(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    days: list[str] = Field(default=[], max_length=7)
    start: str = Field(alias="from", max_length=5)
    end: str = Field(alias="to", max_length=5)
    block_categories: list[str] = Field(default=[], max_length=100)
    allow_categories: list[str] = Field(default=[], max_length=100)

    model_config = {"populate_by_name": True}


class Limit(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    categories: list[str] = Field(default=[], max_length=100)   # empty: all traffic
    minutes: int | None = Field(None, ge=1, le=1440)
    mb: int | None = Field(None, ge=1, le=10_000_000)


class Group(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    subnets: list[str] = Field(default=[], max_length=256)
    block_categories: list[str] = Field(default=[], max_length=100)
    allow: list[str] = Field(default=[], max_length=5000)
    deny: list[str] = Field(default=[], max_length=5000)
    safe_search: bool = False
    strip_ech: bool = True
    bypass_canaries: bool = True
    block_doh: bool = True
    quic: str = "block"
    ad_groups: list[str] = Field(default=[], max_length=100)
    device_names: list[str] = Field(default=[], max_length=100)
    app_except: list[str] = Field(default=[], max_length=500)
    schedule: list[Schedule] = Field(default=[], max_length=20)
    limit: list[Limit] = Field(default=[], max_length=20)
    category_actions: list[str] = Field(default=[], max_length=200)   # "category=block|warn|monitor"
    kind: str = ""   # "" (people) or "iot" (things nobody signs in on: see _clean)
    allow_only: bool = False   # lockdown: only the Always allow list (the filter's GroupCfg::allow_only)
    audit: bool = False   # Audit only for this group: blocks and warnings are only logged (GroupCfg::audit)
    captive: bool = False   # sign-in network: devices nobody is signed in on are asked to sign in (GroupCfg::captive)


class Save(BaseModel):
    version: str
    groups: list[Group] = Field(min_length=1, max_length=100)


def _entry(d: str) -> str:
    """A site, or a site and the start of its addresses ("example.com/games": with HTTPS inspection or plain HTTP).
    A pasted address (https://...) means its whole site, as it always has."""
    d = d.strip()
    if "/" not in d or re.match(r"^[a-z][a-z0-9+.-]*://", d, flags=re.I):
        return _domain(d)
    host, path = d.split("/", 1)
    path = path.split("#")[0].lower()
    if not path:
        return _domain(host)
    if len(path) > 200 or not re.fullmatch(r"[a-z0-9._~!$&'()*+,;=:@%/?-]+", path):
        raise HTTPException(422, f'"{d}": the part after the site name has characters that cannot be in an address.')
    return _domain(host) + "/" + path


def _domain(d: str) -> str:
    d = d.strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d).split("/")[0].split(":")[0]
    # "*.example.com" and "www.example.com" both mean the whole site (entries include subdomains)
    d = d.removeprefix("*.").strip(".")
    if d.startswith("www.") and d.count(".") >= 2:
        d = d[4:]
    if not HOST.match(d) or "." not in d:
        raise HTTPException(422, f'"{d or "(empty)"}" is not a site name (example: example.com).')
    return d


def _hhmm(s: str, end: bool) -> int | None:
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", s.strip())
    if not m:
        return None
    h, mi = int(m[1]), int(m[2])
    if mi >= 60 or h > 24 or (h == 24 and (mi or not end)):
        return None
    return h * 60 + mi


def _schedule(group: str, s: Schedule, categories: set[str]) -> dict:
    name = " ".join(s.name.split())
    if not name or any(c in name for c in "\"\\"):
        raise HTTPException(422, f'Group "{group}": a schedule needs a name (letters, numbers and spaces).')
    where = f'Group "{group}", schedule "{name}"'
    days = [d.strip().lower()[:3] for d in s.days]
    if any(d not in DAYS for d in days):
        raise HTTPException(422, f"{where}: unknown day.")
    a, b = _hhmm(s.start, False), _hhmm(s.end, True)
    if a is None or b is None:
        raise HTTPException(422, f"{where}: times are HH:MM, like 08:00 or 15:30 (24 hours).")
    unknown = [c for c in s.block_categories + s.allow_categories if c not in categories]
    if unknown:
        raise HTTPException(422, f"{where}: unknown category: {', '.join(unknown)}.")
    if not s.block_categories and not s.allow_categories:
        raise HTTPException(422, f"{where}: choose what it blocks or allows.")
    hard = [c for c in s.allow_categories if c in HARD]
    if hard:
        raise HTTPException(422, f"{where}: security categories ({', '.join(hard)}) cannot be allowed by a schedule.")
    dedupe = lambda xs: list(dict.fromkeys(xs))  # noqa: E731
    return {"name": name, "days": [d for d in DAYS if d in days], "from": f"{a // 60:02d}:{a % 60:02d}",
            "to": f"{b // 60:02d}:{b % 60:02d}", "block_categories": dedupe(s.block_categories),
            "allow_categories": dedupe(s.allow_categories)}


SECURITY = ("malware", "phishing", "cryptojacking", "threats")
IOT_NAME = "IoT"


def _iot(g: Group, name: str) -> dict:
    """The IoT group: devices marked as IoT on the Devices page (by MAC address), whatever their address. No content
    filtering, no apps, limits, schedules or own actions, encrypted DNS and QUIC allowed (TVs and speakers use them),
    never asked to sign in; the security categories stay blocked and everything is logged. Its Always allow and
    Always block lists still work."""
    return {"name": name, "kind": "iot", "subnets": [], "block_categories": list(SECURITY),
            "allow": list(dict.fromkeys(_entry(d) for d in g.allow if d.strip())),
            "deny": list(dict.fromkeys(_entry(d) for d in g.deny if d.strip())),
            "safe_search": False, "strip_ech": False, "bypass_canaries": True, "block_doh": False, "quic": "allow",
            "ad_groups": [], "device_names": [], "app_except": [], "schedule": [], "limit": [], "category_actions": []}


def _clean(g: Group, categories: set[str]) -> dict:
    name = g.name.strip()
    if not name or any(c in name for c in "\n\r\t\"\\"):
        raise HTTPException(422, "Group name: use letters, numbers and spaces.")
    if g.kind not in ("", "iot"):
        raise HTTPException(422, f'Group "{name}": unknown kind of group.')
    if g.kind == "iot":
        return _iot(g, name)
    subnets = []
    for s in g.subnets:
        try:
            subnets.append(str(ipaddress.ip_network(s.strip(), strict=False)))
        except ValueError:
            hint = (" A device's name goes under Device names, above." if re.fullmatch(r"[A-Za-z][\w.*-]*", s.strip()) else "")
            raise HTTPException(422, f'Group "{name}": "{s}" is not an address or subnet (example: 10.0.5.0/24).{hint}')
    unknown = [c for c in g.block_categories if c not in categories]
    if unknown:
        raise HTTPException(422, f"Unknown category: {', '.join(unknown)}.")
    ad = [" ".join(x.split()) for x in g.ad_groups if x.strip()]
    if any(len(x) > 256 or any(c in x for c in '"\\') for x in ad):
        raise HTTPException(422, f'Group "{name}": an Active Directory group name is too long or has " or \\ in it.')
    dev = [x.strip() for x in g.device_names if x.strip()]
    if any(len(x) > 64 or not re.fullmatch(r"[A-Za-z0-9_.*?-]+", x) or x.strip("*?") == "" for x in dev):
        raise HTTPException(422, f'Group "{name}": a device name can have letters, numbers, - _ . and * (any '
                                 'characters) or ? (one character), like KIOSK-*.')
    from . import sync
    if not subnets and not ad and not dev and not sync.joined():   # with sites: a shared group may apply to nobody here
        raise HTTPException(422, f'Group "{name}": give it Active Directory groups or device names (who it is for), '
                                 'or addresses (which devices).')
    from . import apps
    known = apps.by_id()
    exc = []
    for x in g.app_except:
        app, _, what = x.partition("=")
        app, what = app.strip(), what.strip().lower()
        if not what:
            continue
        if app not in known:
            raise HTTPException(422, f'Group "{name}": unknown app {app[:40]!r} in its exceptions.')
        try:
            what = str(ipaddress.ip_network(what, strict=False))
        except ValueError:
            what = re.sub(r"^[a-z][a-z0-9+.-]*://", "", what).split("/")[0].split(":")[0].rstrip(".")
            if not HOST.match(what) or "." not in what:
                raise HTTPException(422, f'Group "{name}", {known[app]["name"]}: "{x.partition("=")[2].strip()[:80]}" '
                                         'is not a site name or address (example: ourcompany.screenconnect.com or 203.0.113.5).')
        exc.append(f"{app}={what}")
    if g.quic not in ("block", "allow"):
        raise HTTPException(422, "QUIC must be block or allow.")
    dedupe = lambda xs: list(dict.fromkeys(xs))  # noqa: E731 - keep order, drop repeats
    return {"name": name, "subnets": dedupe(subnets), "block_categories": dedupe(g.block_categories),
            "allow": dedupe(_entry(d) for d in g.allow if d.strip()),
            "deny": dedupe(_entry(d) for d in g.deny if d.strip()),
            "safe_search": g.safe_search, "strip_ech": g.strip_ech, "bypass_canaries": g.bypass_canaries,
            "block_doh": g.block_doh, "quic": g.quic, "ad_groups": list(dict.fromkeys(ad)),
            "device_names": list(dict.fromkeys(dev)), "app_except": dedupe(exc),
            "schedule": _schedules(name, g.schedule, categories), "limit": _limits(name, g.limit, categories),
            "category_actions": _actions(name, g.category_actions, categories),
            **({"allow_only": True} if g.allow_only else {}), **({"audit": True} if g.audit else {}),
            **({"captive": True} if g.captive else {})}


def _actions(group: str, xs: list[str], categories: set[str]) -> list[str]:
    out: dict[str, str] = {}
    for x in xs:
        c, _, a = x.partition("=")
        c, a = c.strip(), a.strip()
        if a not in ACTIONS:
            raise HTTPException(422, f'Group "{group}": a category\'s action is block, warn or monitor.')
        if c in HARD:
            raise HTTPException(422, f'Group "{group}": security categories ({c}) are always blocked.')
        if c not in categories:
            raise HTTPException(422, f'Group "{group}": unknown category in its actions: {c[:40]}.')
        out[c] = a
    return [f"{c}={a}" for c, a in out.items()]


def _limits(group: str, ls: list[Limit], categories: set[str]) -> list[dict]:
    out = []
    for x in ls:
        name = " ".join(x.name.split())
        if not name or any(c in name for c in "\"\\"):
            raise HTTPException(422, f'Group "{group}": a limit needs a name (letters, numbers and spaces).')
        where = f'Group "{group}", limit "{name}"'
        if x.minutes is None and x.mb is None:
            raise HTTPException(422, f"{where}: give minutes a day, megabytes a day, or both.")
        unknown = [c for c in x.categories if c not in categories]
        if unknown:
            raise HTTPException(422, f"{where}: unknown category: {', '.join(unknown)}.")
        hard = [c for c in x.categories if c in HARD]
        if hard:
            raise HTTPException(422, f"{where}: security categories ({', '.join(hard)}) are always blocked.")
        if any(":" in c for c in x.categories):
            raise HTTPException(422, f"{where}: limits count site categories, not apps or download types.")
        d = {"name": name, "categories": list(dict.fromkeys(x.categories))}
        if x.minutes is not None:
            d["minutes"] = x.minutes
        if x.mb is not None:
            d["mb"] = x.mb
        out.append(d)
    names = [d["name"].lower() for d in out]
    if len(set(names)) != len(names):
        raise HTTPException(422, f'Group "{group}": two limits have the same name.')
    return out


def _schedules(group: str, ss: list[Schedule], categories: set[str]) -> list[dict]:
    out = [_schedule(group, s, categories) for s in ss]
    names = [s["name"].lower() for s in out]
    if len(set(names)) != len(names):
        raise HTTPException(422, f'Group "{group}": two schedules have the same name.')
    return out


def _audit(user: str, before: list[dict], after: list[dict], **extra) -> None:
    """One admin log line per policy change, with an id so it can be undone. A removed group keeps its settings."""
    changes = []
    at = {g["name"]: i for i, g in enumerate(before)}
    old = {g["name"]: g for g in before}
    for g in after:
        o = old.pop(g["name"], None)
        if o is None:
            changes.append({"group": g["name"], "change": "added"})
            continue
        for k in GROUP_KEYS:
            if o.get(k) != g.get(k):
                changes.append({"group": g["name"], "setting": k, "from": o.get(k), "to": g.get(k)})
    changes += [{"group": n, "change": "removed", "was": g, "at": at[n]} for n, g in old.items()]
    if not changes:
        return
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "what": "policy", "id": secrets.token_hex(6),
                                "changes": changes, **extra}) + "\n")
    except OSError:
        pass


def _categories(cfg: dict) -> list[dict]:
    have = {x["category"]: x for x in downloaded_lists()}
    out = []
    for lst in cfg.get("list", []):
        c = lst.get("category")
        if c and c not in (x["category"] for x in out):
            d = have.get(c)
            out.append({"category": c, "domains": d["domains"] if d else 0, "downloaded": bool(d)})
    return out


def _group_out(g: dict) -> dict:
    defaults = Group(name="x", subnets=["0.0.0.0/0"]).model_dump(by_alias=True)
    return {k: g.get(k, defaults[k]) for k in GROUP_KEYS}


@router.get("")
def get_policy(user: str = Depends(current_user)):
    cfg, version = _read()
    time.tzset()  # a time zone changed in Settings shows without a restart
    t = time.localtime()
    return {"version": version, "mode": _mode_of(cfg),
            "groups": [_group_out(g) for g in cfg.get("group", [])],
            # the box's local time, as minute of the week (0 = Monday 00:00): which schedules are on now
            "week_minute": t.tm_wday * 1440 + t.tm_hour * 60 + t.tm_min,
            "categories": _categories(cfg)}


_mode_cache: tuple = (None, "block")
MODES = ("audit", "block")


def _mode_of(cfg: dict) -> str:
    return "audit" if cfg.get("audit") else "block"


def mode() -> str:
    """The main switch: audit (Audit only for the whole box: log what would be blocked, block nothing) or block
    (Live: each category blocks, warns or monitors as set; a group can still be Audit only by itself)."""
    global _mode_cache
    try:
        m = os.stat(FILTER).st_mtime_ns
    except OSError:
        return "block"
    if _mode_cache[0] != m:
        try:
            with open(FILTER, "rb") as f:
                _mode_cache = (m, _mode_of(tomllib.load(f)))
        except (OSError, tomllib.TOMLDecodeError):
            _mode_cache = (m, "block")
    return _mode_cache[1]


def audit_mode() -> bool:
    return mode() == "audit"


def _write(cfg: dict, check: bool = True):
    """Check with the filter, keep a .bak, replace, reload. Returns the reload result. check=False only for a change
    that cannot make valid settings invalid (the mode switch): the check loads every category list and can take
    half a minute on a box with big lists."""
    text = dumps(cfg)
    d = os.path.dirname(os.path.abspath(FILTER))
    try:
        fd, tmp = tempfile.mkstemp(prefix=".filter-", suffix=".toml", dir=d)
    except OSError as e:
        raise HTTPException(500, f"Cannot write the settings in {d}: {e.strerror}.")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        try:
            r = subprocess.run([DNS_BIN, "--config", tmp, "check"], capture_output=True, text=True, timeout=120) \
                if check else subprocess.CompletedProcess([], 0, "", "")
        except (OSError, subprocess.TimeoutExpired) as e:
            raise HTTPException(500, f"Could not check the settings: {e}")
        if r.returncode != 0:
            raise HTTPException(422, "The filter refused these settings: " + (r.stderr or r.stdout).strip()[-400:])
        shutil.copy2(FILTER, FILTER + ".bak")
        os.replace(tmp, FILTER)
        tmp = None
    finally:
        if tmp:
            os.unlink(tmp)
    return subprocess.run(RELOAD, capture_output=True, text=True, timeout=30)


class Mode(BaseModel):
    mode: str


@router.get("/mode")
def get_mode(user: str = Depends(current_user)):
    return {"mode": mode()}


@router.put("/mode")
def set_mode(body: Mode, user: str = Depends(current_user)):
    """The main switch: audit (Audit only) or block (Live)."""
    if body.mode not in MODES:
        raise HTTPException(422, "Unknown mode.")
    with _LOCK:
        cfg, _ = _read()
        cfg.pop("audit_overrides", None)  # (the old switch: a category set by hand now always overrides the mode)
        cfg.pop("audit", None)
        cfg.pop("warn", None)  # (the old box-wide Warn mode: Warn is set per category now)
        if body.mode == "audit":
            cfg = {"audit": True, **cfg}
        reload = _write(cfg, check=False)
        try:
            with open(ADMIN_LOG, "a") as f:
                f.write(json.dumps({"t": int(time.time()), "user": user, "what": "mode", "mode": body.mode}) + "\n")
        except OSError:
            pass
        _, version = _read()
    if reload.returncode != 0:
        raise HTTPException(500, "Saved, but the filter did not reload: " + reload.stderr.strip()[-300:])
    return {"mode": body.mode, "version": version}


@router.put("")
def save_policy(body: Save, user: str = Depends(current_user)):
    with _LOCK:
        cfg, version = _read()
        if body.version != version:
            raise HTTPException(409, "The settings were changed somewhere else meanwhile. Reload the page and try again.")
        cats = {c["category"] for c in _categories(cfg)}
        cats |= {c for g in cfg.get("group", []) for c in g.get("block_categories", [])}
        from . import apps, downloads
        cats |= apps.rule_keys() | set(downloads.KINDS)
        groups = [_clean(g, cats) for g in body.groups]
        if sum(g.get("kind") == "iot" for g in groups) > 1:
            raise HTTPException(422, "There can be only one IoT group.")
        if all(g.get("kind") == "iot" for g in groups):
            raise HTTPException(422, "Keep at least one group for people besides the IoT group.")
        names = [g["name"].lower() for g in groups]
        if len(set(names)) != len(names):
            raise HTTPException(422, "Two groups have the same name.")
        before = [_group_out(g) for g in cfg.get("group", [])]
        # keep settings the UI does not show (in an existing group of the same name, or at the top level)
        old = {g.get("name"): g for g in cfg.get("group", [])}
        cfg["group"] = [{**{k: v for k, v in old.get(g["name"], {}).items() if k not in GROUP_KEYS}, **g}
                        for g in groups]
        reload = _write(cfg)
        _audit(user, before, [_group_out(g) for g in cfg["group"]])
        _, new_version = _read()
    from . import sync, users
    users.write_assign()
    sync.on_local_change(user)
    if reload.returncode != 0:
        raise HTTPException(500, "Saved, but the filter did not reload: " + reload.stderr.strip()[-300:])
    return {"ok": True, "version": new_version}


def iot_group() -> str | None:
    """The IoT group's name, when there is one."""
    try:
        cfg, _ = _read()
    except Exception:
        return None
    return next((g["name"] for g in cfg.get("group", []) if g.get("kind") == "iot"), None)


def ensure_iot_group(user: str) -> str:
    """Make the IoT group the first time a device is marked as IoT (placed first: assigned devices go to it whatever
    their address). Returns its name."""
    with _LOCK:
        cfg, _ = _read()
        have = next((g["name"] for g in cfg.get("group", []) if g.get("kind") == "iot"), None)
        if have:
            return have
        before = [_group_out(x) for x in cfg.get("group", [])]
        names = {g.get("name", "").lower() for g in cfg.get("group", [])}
        name = IOT_NAME if IOT_NAME.lower() not in names else "IoT devices"
        cfg["group"] = [_iot(Group(name=name, subnets=[]), name), *cfg.get("group", [])]
        reload = _write(cfg)
        _audit(user, before, [_group_out(x) for x in cfg["group"]])
    from . import sync
    sync.on_local_change(user)
    if reload.returncode != 0:
        raise HTTPException(500, "Saved, but the filter did not reload: " + reload.stderr.strip()[-300:])
    return name


def unallow_site(group: str, site: str, user: str) -> bool:
    """Takes a site off a group's Always allow list (a temporary allow ran out). False when it was not there."""
    return unallow_sites(group, [_domain(site)], user) > 0


def unallow_sites(group: str, entries: list[str], user: str) -> int:
    """Takes entries (as written on the list) off a group's Always allow list in one go. Returns how many."""
    drop = set(entries)
    with _LOCK:
        cfg, _ = _read()
        g = next((x for x in cfg.get("group", []) if x.get("name") == group), None)
        if g is None:
            return 0
        keep = [a for a in g.get("allow", []) if a not in drop]
        n = len(g.get("allow", [])) - len(keep)
        if not n:
            return 0
        before = [_group_out(x) for x in cfg["group"]]
        g["allow"] = keep
        reload = _write(cfg)
        _audit(user, before, [_group_out(x) for x in cfg["group"]])
    from . import sync, users
    users.write_assign()
    sync.on_local_change(user)
    if reload.returncode != 0:
        print("policy: the filter did not reload: " + reload.stderr.strip()[-300:], flush=True)
    return n


def allow_site(group: str, site: str, user: str) -> str:
    """Adds a site to a group's Always allow list (an access request was granted). Returns the site as saved."""
    site = _domain(site)
    with _LOCK:
        cfg, _ = _read()
        g = next((x for x in cfg.get("group", []) if x.get("name") == group), None)
        if g is None:
            raise HTTPException(404, f'The policy group "{group}" no longer exists.')
        before = [_group_out(x) for x in cfg["group"]]
        if site not in g.get("allow", []):
            g["allow"] = [*g.get("allow", []), site]
        reload = _write(cfg)
        _audit(user, before, [_group_out(x) for x in cfg["group"]])
    from . import sync, users
    users.write_assign()
    sync.on_local_change(user)
    if reload.returncode != 0:
        raise HTTPException(500, "Saved, but the filter did not reload: " + reload.stderr.strip()[-300:])
    return site


def block_site(site: str, user: str) -> tuple[str, int]:
    """Adds a site to every group's Always block list (Block site, from the phone app's alerts). Returns the site as
    saved and how many groups did not have it yet."""
    site = _domain(site)
    with _LOCK:
        cfg, _ = _read()
        before = [_group_out(x) for x in cfg.get("group", [])]
        n = 0
        for g in cfg.get("group", []):
            if site not in g.get("deny", []):
                g["deny"] = [*g.get("deny", []), site]
                n += 1
        if not n:
            return site, 0
        reload = _write(cfg)
        _audit(user, before, [_group_out(x) for x in cfg["group"]])
    from . import sync, users
    users.write_assign()
    sync.on_local_change(user)
    if reload.returncode != 0:
        raise HTTPException(500, "Saved, but the filter did not reload: " + reload.stderr.strip()[-300:])
    return site, n


def _undo_one(c: dict, groups: list[dict], by: dict) -> str | None:
    """Undoes one logged change on the settings in place. Returns why it could not, or None."""
    name = c.get("group", "")
    if c.get("change") == "added":
        if name not in by:
            return f"group {name} is gone already"
        groups.remove(by.pop(name))
        return None
    if c.get("change") == "removed":
        if not isinstance(c.get("was"), dict):
            return f"group {name} was removed before the log kept its settings"
        if name in by:
            return f"there is a group called {name} again"
        defaults = Group(name="x", subnets=["0.0.0.0/0"]).model_dump(by_alias=True)
        g = {k: v for k, v in c["was"].items() if k in GROUP_KEYS and v is not None
             and (k in ("name", "subnets") or v != defaults.get(k))}
        groups.insert(min(int(c.get("at", len(groups))), len(groups)), g)
        by[name] = g
        return None
    g, k = by.get(name), c.get("setting")
    if g is None:
        return f"group {name} is gone"
    if k not in GROUP_KEYS or k == "name":
        return None
    cur, a, b = _group_out(g)[k], c.get("from"), c.get("to")
    if cur == a:
        return None
    if cur == b:
        new = a
    elif isinstance(cur, list) and isinstance(a or [], list) and isinstance(b or [], list):
        plus = [x for x in (b or []) if x not in (a or [])]
        minus = [x for x in (a or []) if x not in (b or [])]
        new = [x for x in cur if x not in plus] + [x for x in minus if x not in cur]
    else:
        return f"{name}, {k} was changed again since"
    if new is None:
        g.pop(k, None)
    else:
        g[k] = new
    return None


class Revert(BaseModel):
    id: str = Field(min_length=1, max_length=32)


@router.post("/revert")
def revert(body: Revert, user: str = Depends(admin_user)):
    """Undo one policy change from the admin log, as far as later changes allow (lists are merged)."""
    from .adminlog import _tail
    rows = _tail()
    e = next((r for r in rows if r.get("id") == body.id and r.get("action") == "policy"), None)
    if e is None:
        raise HTTPException(404, "That change is not in the admin log.")
    if any(r.get("reverts") == body.id for r in rows):
        raise HTTPException(409, "That change was undone already.")
    with _LOCK:
        cfg, _ = _read()
        groups = cfg.setdefault("group", [])
        before = [_group_out(g) for g in groups]
        by = {g.get("name"): g for g in groups}
        skipped = [w for w in (_undo_one(c, groups, by) for c in reversed(e.get("changes", []))) if w]
        if [_group_out(g) for g in groups] == before:
            raise HTTPException(409, "Nothing to undo: " + ("; ".join(skipped) if skipped else "the settings are like that already") + ".")
        if not any(g.get("kind") != "iot" for g in groups):
            raise HTTPException(409, "Undoing this would leave no group for people.")
        reload = _write(cfg)
        _audit(user, before, [_group_out(g) for g in groups], reverts=body.id)
    from . import sync, users
    users.write_assign()
    sync.on_local_change(user)
    if reload.returncode != 0:
        raise HTTPException(500, "Undone, but the filter did not reload: " + reload.stderr.strip()[-300:])
    return {"ok": True, "skipped": skipped}
