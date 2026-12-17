"""Screenshots from the Cairnstone Agent (agent part 3): off unless an administrator turns them on for a policy group,
or puts a PC or a person in a screenshot group (by PC name, user name or AD group; the higher group wins, else the
policy group's settings apply).

When on, the agent takes one at a random moment in each period (5, 10, 15 or 30 minutes) while the person is at the
keyboard (never idle or locked, never with an excluded program in front) and sends it by itself
(POST /api/agent/shot). This box then keeps it only when:
  - the PC's policy group still has screenshots on,
  - the program in front is not excluded (password managers... the list is in Settings, Agent),
  - with a browser in front: the browser extension reported the page for that moment, and the page is not in an
    excluded category (banking...), not on the excluded sites (personal email, health portals, this box's own pages)
    and not a private (InPrivate / incognito) window. With no page known, the screenshot is not kept.
What is not kept is never written to disk.

Kept in SHOT_DIR (/var/lib/wsa/shots, root only): one JPEG per screenshot, index.jsonl beside them. Deleted by
themselves after the group's number of days (14 by default), or a person's own number (1 to 90) when set; a disk cap
deletes the oldest first. Seen only by administrators, in Usage for a person, with a reason that goes in the Admin
log, as the rest of that page. Staff are told: the agent shows the notice text below once at each sign-in (per group).
"""
import base64
import binascii
import json
import os
import re
import secrets
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit
from .onscreen import STAY

router = APIRouter()
CONF = os.path.join(STATE_DIR, "shots.json")
SHOT_DIR = os.environ.get("WSA_SHOT_DIR", "/var/lib/wsa/shots")
INDEX = os.path.join(SHOT_DIR, "index.jsonl")
TALLY = os.path.join(SHOT_DIR, "tally.json")   # per day: screenshots that arrived, and why some were not kept
EVERY = (5, 10, 15, 30)
SWITCH_AFTER = (15, 30, 60)   # seconds on the new program or window before a snapshot on a switch
SWITCH_CAP = (6, 12, 20)      # at most so many of those an hour per person
WHY = ("random", "switch", "first-not", "long-stay", "word")   # why the agent took it (onscreen.py: the last three)
MAX_BODY = 1 << 20
MAX_JPEG = 600_000
ID_RE = re.compile(r"[0-9a-f]{24}")
REASON_MIN = 10
_LOCK = threading.Lock()
_PRUNED = [0.0]
NOTICE = ("This computer takes an occasional screenshot of the screen while you work, at random times, for "
          "{org} to review how work time is used. Screenshots are kept for a limited time and seen only by "
          "administrators. They are never kept of banking, health or personal email pages, private browser windows "
          "or password managers.")
NOTICE_WHAT = ("This computer takes an occasional screenshot of the screen while you work, at random times{switch} and "
               "when a program or site not used for work, or a watched word, is on screen, for {org} to review how work "
               "time is used. Screenshots are kept for a limited time and seen only by administrators. They are never "
               "kept of banking, health or personal email pages, private browser windows or password managers.")
NOTICE_SWITCH = ("This computer takes an occasional screenshot of the screen while you work, at random times and when "
                 "you move to another program or window, for {org} to review how work time is used. Screenshots are "
                 "kept for a limited time and seen only by administrators. They are never kept of banking, health or "
                 "personal email pages, private browser windows or password managers.")
EXCLUDE_APPS = ["keepass.exe", "keepassxc.exe", "1password.exe", "bitwarden.exe", "lastpass.exe", "dashlane.exe",
                "credentialuibroker.exe"]
# Mac password managers: never taken, whatever the list says (the list came before the Mac agent)
MAC_NEVER = ["1password.app", "1password 7.app", "bitwarden.app", "keepassxc.app", "lastpass.app", "dashlane.app",
             "passwords.app", "keychain access.app", "enpass.app", "strongbox.app"]
EXCLUDE_SITES = ["mail.google.com", "outlook.live.com", "mail.yahoo.com", "mail.aol.com", "proton.me",
                 "icloud.com", "mychart.org", "mychart.com", "healthcare.gov"]
EXCLUDE_CATS = ["banking", "dating", "adult"]
SITE_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")


# ---- settings ----
def _load() -> dict:
    try:
        with open(CONF) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path: str, d: dict) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".shots-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, path)


def notice_default(org: str, switch: bool = False, what: bool = False) -> str:
    """The box's own notice words, saying when screenshots are taken."""
    if what:
        return NOTICE_WHAT.format(org=org, switch=", when you move to another program or window," if switch else "")
    return (NOTICE_SWITCH if switch else NOTICE).format(org=org)


def _what(g: dict) -> bool:
    return bool(g["first_not"] or g["stay"] or g["words"])


def group_settings(group: str, d: dict | None = None) -> dict:
    g = ((d if d is not None else _load()).get("groups") or {}).get(group) or {}
    every = g.get("every") if g.get("every") in EVERY else 10
    keep = g.get("keep") if isinstance(g.get("keep"), int) and 1 <= g["keep"] <= 90 else 14
    return {"on": bool(g.get("on")), "every": every, "keep": keep, "notice": g.get("notice", True) is not False,
            "switch": bool(g.get("switch")),
            "switch_after": g.get("switch_after") if g.get("switch_after") in SWITCH_AFTER else 30,
            "switch_cap": g.get("switch_cap") if g.get("switch_cap") in SWITCH_CAP else 12,
            "first_not": bool(g.get("first_not")), "stay": g.get("stay") if g.get("stay") in STAY else 0,
            "words": bool(g.get("words"))}


# ---- screenshot groups: screenshots for particular PCs or people, without a policy group of their own ----
SG_KEYS = ("every", "keep", "notice", "switch", "switch_after", "switch_cap", "first_not", "stay", "words")
NAME_RE = re.compile(r"^[^\x00-\x1f<>]{1,60}$")


def sgroups(d: dict | None = None) -> list[dict]:
    """The screenshot groups, highest first: {name, pcs, users, ad, on: True, every...}."""
    out = []
    for g in ((d if d is not None else _load()).get("sgroups") or []):
        if not isinstance(g, dict) or not g.get("name"):
            continue
        st = group_settings("", {"groups": {"": {**g, "on": True}}})
        out.append({"name": str(g["name"]), "pcs": list(g.get("pcs") or []), "users": list(g.get("users") or []),
                    "ad": list(g.get("ad") or []), **st})
    return out


def _bare(user: str) -> str:
    """A user name without its domain (CORP\\jo, jo@corp.example: jo), lowercased."""
    u = (user or "").strip().lower()
    return u.rpartition("\\")[2].partition("@")[0]


def _ad_groups(user: str) -> set[str]:
    """The person's AD groups, lowercased: as the agent or a domain controller logon gave them (looked up in the
    background when not known yet; empty until then)."""
    from . import agentident, users
    key = _bare(user)
    if not key:
        return set()
    g = agentident._GROUPS.get(key)
    if g:
        return {x.lower() for x in g[1]}
    seen = [b for b in users.bindings().values() if _bare(b.get("user", "")) == key and b.get("groups")]
    if seen:
        return {x.lower() for x in max(seen, key=lambda b: b.get("t", 0))["groups"]}
    if time.time() - _ASKED.get(key, 0) > 3600:   # (once an hour: the directory may not be set up)
        _ASKED[key] = time.time()
        try:
            agentident._groups_later([key])
        except Exception:   # noqa: BLE001 - no directory: by PC and name only
            pass
    return set()


_ASKED: dict[str, float] = {}


def covering(pc: str, user: str, d: dict | None = None) -> dict | None:
    """The screenshot group a PC or the person on it is in (the higher one when several), else None."""
    import fnmatch
    pc, me = (pc or "").strip().lower(), _bare(user)
    ad = None
    for g in sgroups(d):
        if pc and any(fnmatch.fnmatchcase(pc, x.lower()) for x in g["pcs"]):
            return g
        if me and any(_bare(x) == me for x in g["users"]):
            return g
        if g["ad"] and me:
            ad = _ad_groups(user) if ad is None else ad
            if any(x.lower() in ad for x in g["ad"]):
                return g
    return None


def effective(group: str, pc: str = "", user: str = "", d: dict | None = None) -> tuple[dict, str]:
    """The screenshot settings for a PC (and the person on it): its screenshot group's, else its policy group's.
    Returns (settings, screenshot group name or "")."""
    d = d if d is not None else _load()
    sg = covering(pc, user, d)
    return (sg, sg["name"]) if sg else (group_settings(group, d), "")


def settings(d: dict | None = None) -> dict:
    d = d if d is not None else _load()
    from . import branding
    org = "your organisation"
    try:
        org = branding.load().get("name") or org
    except Exception:   # noqa: BLE001 - the default words
        pass
    return {"notice_text": d.get("notice_text") or NOTICE.format(org=org),
            "exclude_apps": list(d.get("exclude_apps", EXCLUDE_APPS)),
            "exclude_sites": list(d.get("exclude_sites", EXCLUDE_SITES)),
            "exclude_cats": list(d.get("exclude_cats", EXCLUDE_CATS)),
            "cap_mb": d.get("cap_mb") if isinstance(d.get("cap_mb"), int) and d["cap_mb"] >= 100 else 5000,
            "people": dict(d.get("people") or {}), "org": org}


def _group_of(ip: str) -> str:
    """The group the filter puts this address in now (it knows who is signed in there), else the group of its
    newest lookup, else the first group. (A PC whose lookups go through a domain controller has no lookups of its
    own here, so the filter's own answer comes first.)"""
    from .worktime import _group_names, group_of
    try:
        from .awayblock import _group_by_address
        g = _group_by_address(ip) if ip else None
    except Exception:   # noqa: BLE001 - the filter not running: the other ways
        g = None
    return g if g and g in _group_names() else group_of([ip])


def told(ip: str, pc: str = "", user: str = "") -> dict:
    """For the PCs list: the group the PC's address is in, whether screenshots are on for it, and the screenshot
    group that puts them on (by the PC's name or the person signed in), if any."""
    g = _group_of(ip)
    st, sg = effective(g, pc, user)
    return {"group": g, "on": st["on"], "sgroup": sg}


def for_pc(ip: str, group: str | None = None, pc: str = "", user: str = "") -> dict:
    """What the agent is told (in the answer to its reports): screenshots off ({}) or how."""
    d = _load()
    g, _ = effective(_group_of(ip) if group is None else group, pc, user, d)
    if not g["on"]:
        return {}
    s = settings(d)
    notice = s["notice_text"]
    if (g["switch"] or _what(g)) and not d.get("notice_text"):   # the words still the box's own: say so
        notice = notice_default(s["org"], g["switch"], _what(g))
    out = {"every": g["every"] * 60, "notice": notice if g["notice"] else "",
           "exclude": s["exclude_apps"] + [a for a in MAC_NEVER if a not in s["exclude_apps"]]}
    if g["switch"]:
        out.update(switch=g["switch_after"], switch_cap=g["switch_cap"])
    return out


# ---- what is not kept ----
def _host_excluded(host: str, s: dict, cats: dict) -> str:
    from .agent import settings as agent_settings
    from .devices import site_of
    box = (agent_settings().get("box") or "").split("://", 1)[-1].split(":", 1)[0].lower()
    for x in s["exclude_sites"] + ([box] if box else []):
        if host == x or host.endswith("." + x):
            return "excluded site"
    if cats.get(site_of(host), "") in s["exclude_cats"]:
        return "excluded category"
    return ""


def _categories(hosts: set[str]) -> dict:
    from . import history
    from .devices import site_of
    sites = sorted({site_of(h) for h in hosts})
    if not sites:
        return {}
    try:
        with history._LOCK:
            db = history.connect()
            try:
                return dict(db.execute(f"SELECT site, MAX(category) FROM hourly WHERE site IN ({','.join('?' * len(sites))}) "
                                       "AND category NOT IN ('', 'quic') GROUP BY site", sites).fetchall())
            finally:
                db.close()
    except Exception:   # noqa: BLE001 - no history: no categories
        return {}


def why_not(app: str, t: int, user: str, ip: str, s: dict, events: list[dict] | None = None) -> str:
    """'' when the screenshot may be kept, else why not."""
    from . import appcat, extension
    from .worktime import norm_user
    if app in s["exclude_apps"] or app in MAC_NEVER:
        return "excluded program"
    if appcat.category_of(app) != "browser":
        return ""
    me = norm_user(user)
    hosts, incog = set(), False
    for e in events if events is not None else extension._tail():
        if e.get("k") not in ("nav", "active"):
            continue
        said = e.get("user")
        if (norm_user(said) != me) if said and me else (e.get("ip") != ip):
            continue
        et, secs = e.get("t", 0), int(e.get("secs", 0) or 0)
        if et - secs - 60 <= t <= et + secs + 60:
            if h := extension.host_of(e.get("url", "")):
                hosts.add(h)
            incog = incog or bool(e.get("incog"))
    if not hosts:
        return "browser page not known"
    if incog:
        return "private window"
    cats = _categories(hosts)
    for h in hosts:
        if why := _host_excluded(h, s, cats):
            return why
    return ""


# ---- what arrived, and why some were not kept (shown under the settings, so "none" can be explained) ----
WHY_TEXT = {"browser page not known": "a browser in front, but no page from the browser extension for that moment",
            "private window": "a private browser window", "excluded site": "an excluded site",
            "excluded category": "an excluded site category", "excluded program": "an excluded program",
            "too old": "taken more than three days before it arrived", "off": "screenshots off for the PC's group"}


def _tally(why: str, now: float | None = None) -> None:
    now = now or time.time()
    day = time.strftime("%Y-%m-%d", time.localtime(now))
    with _LOCK:
        try:
            with open(TALLY) as f:
                d = json.load(f)
            d = d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            d = {}
        t = d.setdefault(day, {})
        t["arrived"] = t.get("arrived", 0) + 1
        if why:
            t[why] = t.get(why, 0) + 1
        d = {k: d[k] for k in sorted(d)[-8:]}
        try:
            os.makedirs(SHOT_DIR, mode=0o700, exist_ok=True)
            _write_json(TALLY, d)
        except OSError as e:   # only the count is lost: never the upload's answer
            print(f"screenshot tally: {e}", flush=True)


def tally(days: int = 7, now: float | None = None) -> dict:
    """{arrived, kept, not_kept: [{why, text, count}]} over the last days."""
    now = now or time.time()
    since = time.strftime("%Y-%m-%d", time.localtime(now - (days - 1) * 86400))
    try:
        with open(TALLY) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    arrived, why = 0, {}
    for day, t in (d.items() if isinstance(d, dict) else []):
        if day < since or not isinstance(t, dict):
            continue
        for k, v in t.items():
            if k == "arrived":
                arrived += int(v)
            else:
                why[k] = why.get(k, 0) + int(v)
    refused = sum(why.values())
    return {"days": days, "arrived": arrived, "kept": arrived - refused,
            "not_kept": [{"why": k, "text": WHY_TEXT.get(k, k), "count": v} for k, v in sorted(why.items(), key=lambda x: -x[1])]}


# ---- the store ----
def _index() -> list[dict]:
    try:
        with open(INDEX) as f:
            return [json.loads(x) for x in f if x.strip()]
    except (OSError, ValueError):
        return []


def _path(e: dict) -> str:
    return os.path.join(SHOT_DIR, time.strftime("%Y-%m-%d", time.localtime(e["t"])), e["id"] + ".jpg")


def keep_days(e: dict, d: dict) -> int:
    from .worktime import norm_user
    own = (d.get("people") or {}).get(norm_user(e.get("user", "")))
    if isinstance(own, int) and 1 <= own <= 90:
        return own
    if e.get("sgroup"):   # taken for a screenshot group: its days, while it is there
        for g in sgroups(d):
            if g["name"] == e["sgroup"]:
                return g["keep"]
    return group_settings(e.get("group", ""), d)["keep"]


def prune(now: float | None = None, force: bool = False) -> int:
    """Delete what is past its keeping time, then the oldest beyond the disk cap. Returns how many went."""
    now = now or time.time()
    if not force and now - _PRUNED[0] < 600:
        return 0
    _PRUNED[0] = now
    d = _load()
    cap = settings(d)["cap_mb"] << 20
    with _LOCK:
        idx = _index()
        keep, gone = [], []
        for e in idx:
            (gone if e["t"] < now - keep_days(e, d) * 86400 else keep).append(e)
        total = sum(e.get("size", 0) for e in keep)
        keep.sort(key=lambda e: e["t"])
        while keep and total > cap:
            e = keep.pop(0)
            total -= e.get("size", 0)
            gone.append(e)
        if not gone:
            return 0
        for e in gone:
            try:
                os.remove(_path(e))
            except OSError:
                pass
        _rewrite(keep)
    for day in os.listdir(SHOT_DIR) if os.path.isdir(SHOT_DIR) else []:
        p = os.path.join(SHOT_DIR, day)
        if os.path.isdir(p) and not os.listdir(p):
            os.rmdir(p)
    return len(gone)


def _rewrite(entries: list[dict]) -> None:
    fd, tmp = tempfile.mkstemp(dir=SHOT_DIR, prefix=".index-")
    with os.fdopen(fd, "w") as f:
        f.write("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in entries))
    os.replace(tmp, INDEX)


@router.post("/api/agent/shot")
async def upload(request: Request):
    from . import agent
    pid, p, d = agent.authed(request)
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise HTTPException(413, "Too large.")
    try:
        body = json.loads(raw)
        t = int(body["t"])
        jpg = base64.b64decode(body["jpeg"], validate=True)
    except (ValueError, KeyError, TypeError, binascii.Error):
        raise HTTPException(422, "Not understood.")
    if not jpg.startswith(b"\xff\xd8\xff") or len(jpg) > MAX_JPEG:
        raise HTTPException(422, "Not a JPEG.")
    now = time.time()
    if not now - 3 * 86400 < t < now + 300:
        _tally("too old", now)
        return {"kept": False, "why": "too old"}
    ip = request.client.host if request.client else ""
    group = _group_of(ip)
    user = agent._said(body.get("user"))
    st, sg = effective(group, p.get("computer", ""), user)
    if not st["on"]:   # (the person in front, not only the PC: a shared PC's other users are not covered)
        _tally("off", now)
        raise HTTPException(403, "Screenshots are off for this PC's group.")
    app = str(body.get("app") or "").lower()[:100]
    if app and not agent.APP_RE.fullmatch(app):
        raise HTTPException(422, "Not understood.")
    why = why_not(app, t, user, ip, settings())
    _tally(why, now)
    if why:
        return {"kept": False, "why": why}
    e = {"id": secrets.token_hex(12), "t": t, "pc": pid, "computer": p.get("computer", ""), "user": user, "ip": ip,
         "app": app, "group": group, "size": len(jpg), **({"sgroup": sg} if sg else {})}
    if body.get("why") in WHY and body["why"] != "random":   # (any agent may say so: it only labels the shot)
        e["why"] = body["why"]
    if agent.settings(d)["titles"] and (title := " ".join(str(body.get("title") or "").split())[:300]):
        e["title"] = title
    path = _path(e)
    with _LOCK:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        os.chmod(SHOT_DIR, 0o700)
        with open(path, "wb", opener=lambda p_, fl: os.open(p_, fl, 0o600)) as f:
            f.write(jpg)
        with open(INDEX, "a") as f:
            f.write(json.dumps(e, separators=(",", ":")) + "\n")
    prune(now)
    return {"kept": True}


# ---- administrators ----
@router.get("/api/shots/settings")
def get_settings(user: str = Depends(admin_user)):
    from .worktime import _group_names
    d = _load()
    s = settings(d)
    s.pop("people")
    org = s.pop("org")
    gs = [group_settings(g, d) for g in _group_names()]
    if not d.get("notice_text"):
        s["notice_text"] = notice_default(org, any(g["switch"] for g in gs), any(_what(g) for g in gs))
    used = sum(e.get("size", 0) for e in _index())
    return {**s, "groups": {g: group_settings(g, d) for g in _group_names()}, "sgroups": sgroups(d), "every_choices": list(EVERY),
            "switch_after_choices": list(SWITCH_AFTER), "switch_cap_choices": list(SWITCH_CAP), "stay_choices": list(STAY),
            "used_mb": round(used / 1048576, 1), "count": len(_index()), "tally": tally()}


class GroupShots(BaseModel):
    on: bool = False
    every: int = 10
    keep: int = Field(14, ge=1, le=90)
    notice: bool = True
    switch: bool = False
    switch_after: int = 30
    switch_cap: int = 12
    first_not: bool = False
    stay: int = 0
    words: bool = False


class ScreenshotGroup(GroupShots):
    name: str = Field(min_length=1, max_length=60)
    pcs: list[str] = Field(default_factory=list, max_length=500)
    users: list[str] = Field(default_factory=list, max_length=500)
    ad: list[str] = Field(default_factory=list, max_length=100)


class ShotSettings(BaseModel):
    groups: dict[str, GroupShots] = Field(default_factory=dict)
    sgroups: list[ScreenshotGroup] = Field(default_factory=list, max_length=50)
    notice_text: str = Field("", max_length=1500)
    exclude_apps: list[str] = Field(default_factory=list, max_length=300)
    exclude_sites: list[str] = Field(default_factory=list, max_length=500)
    exclude_cats: list[str] = Field(default_factory=list, max_length=50)
    cap_mb: int = Field(5000, ge=100, le=1_000_000)


@router.put("/api/shots/settings")
def put_settings(body: ShotSettings, user: str = Depends(admin_user)):
    from .appcat import clean
    from .worktime import CATEGORIES, _group_names
    names = _group_names()
    if bad := [g for g in body.groups if g not in names]:
        raise HTTPException(422, f"No such policy group: {', '.join(bad)}")
    if bad := [g for g, x in body.groups.items() if x.every not in EVERY]:
        raise HTTPException(422, "Every 5, 10, 15 or 30 minutes.")
    if [g for g, x in body.groups.items() if x.switch_after not in SWITCH_AFTER or x.switch_cap not in SWITCH_CAP]:
        raise HTTPException(422, "On a switch: after 15, 30 or 60 seconds, up to 6, 12 or 20 an hour.")
    if [g for g, x in body.groups.items() if x.stay not in STAY]:
        raise HTTPException(422, "Not work in front: after 10, 20 or 30 minutes, or off.")
    if bad := [c for c in body.exclude_cats if c not in CATEGORIES]:
        raise HTTPException(422, f"Not a category: {', '.join(bad)}")
    sites = []
    for x in body.exclude_sites:
        x = x.strip().lower().rstrip(".")
        if x and not SITE_RE.match(x):
            raise HTTPException(422, f"Not a site name: {x}")
        if x and x not in sites:
            sites.append(x)
    apps = []
    for a in body.exclude_apps:
        if a.strip() and (a := clean(a)) not in apps:
            apps.append(a)
    sg_out, seen = [], set()
    for x in body.sgroups:
        name = " ".join(x.name.split())
        if not NAME_RE.match(name):
            raise HTTPException(422, "A screenshot group needs a name (up to 60 characters).")
        if name.lower() in seen:
            raise HTTPException(422, f"Two screenshot groups are called {name}.")
        seen.add(name.lower())
        if x.every not in EVERY or x.switch_after not in SWITCH_AFTER or x.switch_cap not in SWITCH_CAP or x.stay not in STAY:
            raise HTTPException(422, f"{name}: pick from the lists.")
        tidy = lambda xs, n: list(dict.fromkeys(" ".join(v.split())[:n] for v in xs if v.strip()))  # noqa: E731
        pcs, users_, ad = tidy(x.pcs, 63), tidy(x.users, 120), tidy(x.ad, 256)
        if bad := [v for v in pcs + users_ if re.search(r"[\x00-\x1f<>\"]", v)]:
            raise HTTPException(422, f"{name}: not a PC or user name: {bad[0]}")
        if not (pcs or users_ or ad):
            raise HTTPException(422, f"{name}: add at least one PC, person or AD group.")
        sg_out.append({"name": name, "pcs": pcs, "users": users_, "ad": ad,
                       **{k: v for k, v in x.model_dump().items() if k in SG_KEYS}})
    notice = " ".join(body.notice_text.split())
    org = settings()["org"]
    if notice in {notice_default(org, a, b) for a in (False, True) for b in (False, True)}:
        notice = ""   # the box's own words, unchanged: kept as the box's (they follow On a switch)
    with _LOCK:
        d = _load()
        prev = {k: d[k] for k in ("groups", "sgroups", "notice_text", "exclude_apps", "exclude_sites", "exclude_cats",
                                  "cap_mb") if k in d}
        before = {g: group_settings(g, d)["on"] for g in names}
        before_sg = {g["name"]: g for g in sgroups(d)}
        d.update(groups={g: x.model_dump() for g, x in body.groups.items()}, sgroups=sg_out,
                 notice_text=notice, exclude_apps=apps, exclude_sites=sites,
                 exclude_cats=list(dict.fromkeys(body.exclude_cats)), cap_mb=body.cap_mb)
        _write_json(CONF, d)
    on = [g for g, x in body.groups.items() if x.on]
    sgc = [f"{g['name']}: added" for g in sg_out if g["name"] not in before_sg]
    sgc += [f"{n}: removed" for n in before_sg if n not in {g["name"] for g in sg_out}]
    sgc += [f"{g['name']}: changed" for g in sg_out if g["name"] in before_sg
            and any(before_sg[g["name"]].get(k) != g[k] for k in ("pcs", "users", "ad", *SG_KEYS))]
    if [g["name"] for g in sg_out if g["name"] in before_sg] != [n for n in before_sg if n in {g["name"] for g in sg_out}]:
        sgc.append("order changed")
    audit(user, "shots-settings", id=secrets.token_hex(6), before=prev, screenshot_groups="; ".join(sgc) or "none",
          on=",".join(on) or "none",
          changed=",".join(g for g in names if before[g] != (g in on)) or "none",
          keep=",".join(f"{g}:{x.keep}" for g, x in body.groups.items() if x.on),
          switch=",".join(g for g, x in body.groups.items() if x.on and x.switch) or "none",
          onscreen=",".join(f"{g}:" + "+".join(w for w, on in (("first", x.first_not), (f"stay{x.stay}", x.stay), ("words", x.words)) if on)
                            for g, x in body.groups.items() if x.on and (x.first_not or x.stay or x.words)) or "none")
    prune(force=True)
    return get_settings(user)


class Revert(BaseModel):
    id: str = Field(min_length=1, max_length=32)


@router.post("/api/shots/revert")
def revert(body: Revert, user: str = Depends(admin_user)):
    """Undo a change to the screenshot settings (Admin log): the settings as they were before it. Only the newest
    such change, so a later one is never undone with it."""
    from .adminlog import _tail
    rows = [r for r in _tail() if r.get("action") == "shots-settings"]
    e = next((r for r in rows if r.get("id") == body.id), None)
    if e is None or not isinstance(e.get("before"), dict):
        raise HTTPException(404, "That change is not in the admin log.")
    if any(r.get("reverts") == body.id for r in rows):
        raise HTTPException(409, "That change was undone already.")
    gone = {r.get("reverts") for r in rows if r.get("reverts")}
    standing = [r for r in rows if not r.get("reverts") and r.get("id") not in gone]
    if not standing or standing[-1] is not e:
        raise HTTPException(409, "The screenshot settings were changed again since: undo the newer change first.")
    with _LOCK:
        d = _load()
        for k in ("groups", "sgroups", "notice_text", "exclude_apps", "exclude_sites", "exclude_cats", "cap_mb"):
            d.pop(k, None)
        d.update(e["before"])
        _write_json(CONF, d)
    audit(user, "shots-settings", id=secrets.token_hex(6), reverts=body.id,
          on=",".join(g for g, x in (d.get("groups") or {}).items() if isinstance(x, dict) and x.get("on")) or "none",
          screenshot_groups=", ".join(g["name"] for g in sgroups(d)) or "none")
    prune(force=True)
    return {"ok": True}


@router.get("/api/shots")
def list_shots(person: str = Query(..., min_length=1, max_length=260), days: int = Query(7, ge=1, le=92),
               reason: str = Query("", max_length=300), user: str = Depends(admin_user)):
    """One person's screenshots, newest first. Each look needs a reason, written to the Admin log."""
    from .worktime import norm_user
    reason = " ".join(reason.split())
    if len(reason) < REASON_MIN:
        raise HTTPException(422, "Say why you are looking (at least 10 characters): it goes in the Admin log.")
    prune()
    d = _load()
    me, since = norm_user(person), time.time() - days * 86400
    got = [e for e in _index() if norm_user(e.get("user", "")) == me and e["t"] >= since]
    got.sort(key=lambda e: -e["t"])
    audit(user, "person-shots", person=person, days=days, count=len(got), reason=reason)
    own = (d.get("people") or {}).get(me)
    keep = {}
    for e in got:   # each screenshot's days: its screenshot group's, else its policy group's
        label = f"{e['sgroup']} (screenshot group)" if e.get("sgroup") else e.get("group", "")
        keep.setdefault(label, keep_days({**e, "user": ""}, d))
    sg = covering("", person, d)
    return {"person": person, "shots": got[:500], "count": len(got), "own_keep": own, "keep": keep,
            "sgroup": sg["name"] if sg else ""}


@router.get("/api/shots/device/count")
def device_count(ip: str = Query(..., min_length=2, max_length=45), hours: int = Query(24, ge=1, le=24 * 92),
                 user: str = Depends(admin_user)):
    """How many screenshots a device has in the last `hours` (only the number: looking at them needs a reason)."""
    since = time.time() - hours * 3600
    got = [e for e in _index() if e.get("ip") == ip and e["t"] >= since]
    return {"ip": ip, "hours": hours, "count": len(got),
            "people": sorted({e.get("user", "") for e in got if e.get("user")})}


@router.get("/api/shots/device")
def device_shots(ip: str = Query(..., min_length=2, max_length=45), hours: int = Query(24, ge=1, le=24 * 92),
                 reason: str = Query("", max_length=300), user: str = Depends(admin_user)):
    """One device's screenshots, newest first (a device page). Each look needs a reason, written to the Admin log."""
    reason = " ".join(reason.split())
    if len(reason) < REASON_MIN:
        raise HTTPException(422, "Say why you are looking (at least 10 characters): it goes in the Admin log.")
    prune()
    since = time.time() - hours * 3600
    got = sorted((e for e in _index() if e.get("ip") == ip and e["t"] >= since), key=lambda e: -e["t"])
    audit(user, "device-shots", device=ip, hours=hours, count=len(got), reason=reason)
    return {"ip": ip, "shots": got[:500], "count": len(got)}


@router.get("/api/shots/{sid}.jpg")
def get_shot(sid: str, user: str = Depends(admin_user)):
    if not ID_RE.fullmatch(sid):
        raise HTTPException(404, "No such screenshot.")
    e = next((e for e in _index() if e["id"] == sid), None)
    if not e or not os.path.isfile(_path(e)):
        raise HTTPException(404, "No such screenshot.")
    return FileResponse(_path(e), media_type="image/jpeg", headers={"Cache-Control": "private, max-age=3600"})


@router.delete("/api/shots/{sid}")
def delete_shot(sid: str, user: str = Depends(admin_user)):
    if not ID_RE.fullmatch(sid):
        raise HTTPException(404, "No such screenshot.")
    with _LOCK:
        idx = _index()
        e = next((e for e in idx if e["id"] == sid), None)
        if not e:
            raise HTTPException(404, "No such screenshot.")
        try:
            os.remove(_path(e))
        except OSError:
            pass
        _rewrite([x for x in idx if x["id"] != sid])
    audit(user, "shot-delete", person=e.get("user", ""), t=e["t"])
    return {"ok": True}


class PersonKeep(BaseModel):
    person: str = Field(min_length=1, max_length=260)
    days: int | None = Field(None, ge=1, le=90)   # None: the group's


@router.put("/api/shots/person")
def put_person(body: PersonKeep, user: str = Depends(admin_user)):
    from .worktime import norm_user
    me = norm_user(body.person)
    with _LOCK:
        d = _load()
        people = d.setdefault("people", {})
        if body.days is None:
            people.pop(me, None)
        else:
            people[me] = body.days
        _write_json(CONF, d)
    audit(user, "shots-keep", person=body.person, days=body.days or "group")
    prune(force=True)
    return {"own_keep": body.days}
