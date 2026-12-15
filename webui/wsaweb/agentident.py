"""The agent's word on who a PC is: its name, its network cards and addresses and who is signed in, sent at start, at
once when any of them changes (a new DHCP address, a VPN tunnel, a sign-in or out) and every 5 minutes
(POST /api/agent/hello). For policy groups it counts before the domain controllers' sign-ins (users.pc_for,
users.user_for): it is the PC itself speaking, about now.

It is only taken for an address while it is fresh (heard within FRESH, about two hellos: the agent stopped or the PC
left, and the other sources count again) and never when a different network card is at the address now (the
address went to another device, a phone say) or the VPN tunnel at the address started after it.

The hello also carries the agent's check of the box's HTTPS inspection CA: whether the PC trusts it (Yes, No, Chain
incomplete), checked at the agent's start, when the CA changes (the answer carries the current one) and daily.
Kept in STATE_DIR/agent-ident.json: {pc id: {t, ip, computer, macs, ips, users, version, ca?: {sha256, result, why, t}}}.
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request

from .auth import STATE_DIR, current_user

router = APIRouter(prefix="/api/agent")
FILE = os.path.join(STATE_DIR, "agent-ident.json")
FRESH = 11 * 60
SAVE_EVERY = 60
MAC_RE = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
SHA_RE = re.compile(r"[0-9A-F]{2}(:[0-9A-F]{2}){31}")
RESULTS = ("yes", "no", "incomplete")
_LOCK = threading.Lock()
_STATE: dict | None = None
_BY_IP: dict | None = None
_SAVED = 0.0
_GROUPS: dict[str, tuple[float, list[str]]] = {}


def _load() -> dict:
    global _STATE
    if _STATE is None:
        try:
            with open(FILE) as f:
                _STATE = json.load(f)
            assert isinstance(_STATE, dict)
        except (OSError, ValueError, AssertionError):
            _STATE = {}
    return _STATE


def _save() -> None:
    global _SAVED
    try:
        os.makedirs(os.path.dirname(FILE), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(FILE), prefix=".agent-ident-")
        with os.fdopen(fd, "w") as f:
            json.dump(_STATE, f, separators=(",", ":"))
        os.chmod(tmp, 0o600)
        os.replace(tmp, FILE)
        _SAVED = time.time()
    except OSError as e:
        print(f"agent hello: {e}", flush=True)


def _index() -> dict:
    """Address -> the newest hello from it (another PC's later hello there replaces it)."""
    global _BY_IP
    if _BY_IP is None:
        out: dict = {}
        for pid, r in _load().items():
            ip = r.get("ip")
            if ip and (ip not in out or r["t"] > out[ip]["t"]):
                out[ip] = {**r, "pc": pid}
        _BY_IP = out
    return _BY_IP


def reset() -> None:
    """(tests) Read the file again."""
    global _STATE, _BY_IP
    with _LOCK:
        _STATE = _BY_IP = None


def addresses() -> set[str]:
    """Every address an agent said hello from last (fresh or not: at() decides)."""
    with _LOCK:
        return set(_index())


def at(ip: str, now: float | None = None, mac: str | None = None, tunnel=None) -> dict | None:
    """The agent's fresh word for an address, or None: not heard within FRESH, a different network card at the
    address now (`mac`), or (a VPN address) no tunnel up there now or one that started after it spoke (`tunnel`:
    users._tunnel's answer)."""
    now = now or time.time()
    with _LOCK:
        r = _index().get(ip)
    if not r or now - r["t"] > FRESH:
        return None
    if mac and r.get("macs") and mac not in r["macs"]:
        return None
    if tunnel is False or (tunnel and r["t"] < tunnel[0] - 5):
        return None
    return r


def the_user(r: dict) -> str | None:
    """The one person signed in, or None (nobody, or several on a shared PC: the box cannot tell whose traffic)."""
    us = r.get("users") or []
    return us[0] if len(us) == 1 else None


def binding(r: dict, mac: str | None = None) -> dict | None:
    """The signed-in person as a logon record (users.user_for): {user, domain, t, how: "agent", dc, groups}."""
    u = the_user(r)
    if not u:
        return None
    dom, _, name = u.rpartition("\\")
    b = {"user": name, "domain": dom.upper(), "t": int(r["t"]), "how": "agent", "dc": "agent on " + r.get("computer", ""),
         "computer": r.get("computer", "")}
    g = _GROUPS.get(name.lower())
    if g:
        b["groups"] = g[1]
    if mac:
        b["mac"] = mac
    return b


def _groups_later(names: list[str]) -> None:
    """The AD groups of the people an agent names: from a domain controller's logon of the same person, else the
    directory (Settings, Directory), in the background; kept an hour."""
    from . import users
    binds = users.bindings()
    todo = []
    for n in names:
        key = n.rpartition("\\")[2].lower()
        if key in _GROUPS and time.time() - _GROUPS[key][0] < 3600:
            continue
        seen = [b for b in binds.values() if b.get("user", "").lower() == key and b.get("groups")]
        if seen:
            _GROUPS[key] = (time.time(), max(seen, key=lambda b: b["t"])["groups"])
        else:
            todo.append(key)
    if not todo:
        return

    def run():
        from . import directory
        done = False
        for key in todo[:20]:
            try:
                gs = directory.groups_for(key)
            except Exception:   # noqa: BLE001 - not set up, or the directory did not answer
                gs = None
            if gs is not None:
                _GROUPS[key] = (time.time(), gs[:300])
                done = True
        if done:
            users.write_assign()
    threading.Thread(target=run, daemon=True).start()


def _ca_text() -> str:
    """The box's inspection CA and the certificates above it (PEM, its own first), "" when there is none."""
    from . import inspection
    try:
        with open(inspection.CERT) as f:
            return "\n".join(c.strip() for c in inspection.PEM_RE.findall(f.read())) + "\n"
    except OSError:
        return ""


def _list(v, n: int, ok) -> list[str]:
    out = []
    for x in v if isinstance(v, list) else []:
        x = str(x).strip()
        if ok(x) and x not in out:
            out.append(x)
    return sorted(out)[:n]


def _ipok(x: str) -> bool:
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False


@router.post("/hello")
async def hello(request: Request):
    from . import agent, users
    pid, p, _ = agent.authed(request)
    raw = await request.body()
    if len(raw) > 64 << 10:
        raise HTTPException(413, "Too large.")
    try:
        body = json.loads(raw)
        assert isinstance(body, dict)
    except (ValueError, AssertionError):
        raise HTTPException(422, "Not understood.")
    ip = (request.client.host if request.client else "").removeprefix("::ffff:")
    now = int(time.time())
    rec = {"t": now, "ip": ip, "computer": agent._said(body.get("computer")) or p.get("computer", ""),
           "macs": _list(body.get("macs"), 16, lambda x: bool(MAC_RE.fullmatch(x.lower()))),
           "ips": _list(body.get("ips"), 32, _ipok),
           "users": _list(body.get("users"), 20, lambda x: bool(agent.NAME_RE.fullmatch(x))),
           "version": agent._said(body.get("version"), 40)}
    rec["macs"] = [m.lower() for m in rec["macs"]]
    ca = body.get("ca")
    with _LOCK:
        d = _load()
        old = d.get(pid) or {}
        if isinstance(ca, dict) and SHA_RE.fullmatch(str(ca.get("sha256", ""))) and ca.get("result") in RESULTS:
            # t: when the agent checked (its own clock, never later than now)
            rec["ca"] = {"sha256": ca["sha256"], "result": ca["result"], "why": " ".join(str(ca.get("why") or "").split())[:200],
                         "t": min(agent._num(ca.get("t"), 1 << 40) or now, now)}
        elif old.get("ca"):
            rec["ca"] = old["ca"]
        moved = any(old.get(k) != rec[k] for k in ("ip", "computer", "macs", "users"))
        d[pid] = rec
        global _BY_IP
        _BY_IP = None
        if moved or old.get("ca") != rec.get("ca") or time.time() - _SAVED > SAVE_EVERY:
            _save()
    if rec["users"]:
        _groups_later(rec["users"])
    if moved:
        users.write_assign()   # the policy group follows at once
    return {"ca": _ca_text()}


def forget(pid: str) -> None:
    """The PC was removed (Settings, Agent)."""
    with _LOCK:
        d = _load()
        if d.pop(pid, None) is not None:
            global _BY_IP
            _BY_IP = None
            _save()


def ca_sha() -> str:
    """The SHA-256 fingerprint of the box's CA now (as the agent sends it), "" when there is none."""
    m = re.search(r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----", _ca_text())
    if not m:
        return ""
    try:
        h = hashlib.sha256(base64.b64decode("".join(m.group(1).split()))).hexdigest().upper()
    except ValueError:
        return ""
    return ":".join(h[i:i + 2] for i in range(0, 64, 2))


def ca_state(now: float | None = None) -> dict[str, dict]:
    """Address -> the agent's check of the CA in use now: {result: yes|no|incomplete|old (it checked an earlier
    CA), why, t, computer, pc}; for each PC whose agent said hello in the last 3 days (at its last address)."""
    now = now or time.time()
    cur = ca_sha()
    if not cur:
        return {}
    with _LOCK:
        recs = {pid: dict(r) for pid, r in _load().items()}
    out = {}
    for pid, r in sorted(recs.items(), key=lambda kv: kv[1]["t"]):
        c = r.get("ca")
        if now - r["t"] > 3 * 86400 or not r.get("ip") or not c:
            continue
        out[r["ip"]] = {"result": c["result"] if c["sha256"].upper() == cur else "old", "why": c.get("why", ""),
                        "t": c.get("t"), "computer": r.get("computer", ""), "pc": pid}
    return out


CA_TEXT = {"yes": "Installed", "no": "Not installed", "incomplete": "Chain incomplete", "old": "Not checked since the CA changed"}


def ca_summary(now: float | None = None) -> dict:
    """Per policy group (the group each PC's agent was last put in): how many PCs trust the CA, and the PCs that do
    not, for the HTTPS inspection page. inspected: the groups inspection is on for."""
    from . import agent, inspection
    st = ca_state(now)
    pcs = agent._pcs()
    ins = inspection.load()
    groups: dict[str, dict] = {}
    for ip, c in st.items():
        g = ((pcs.get(c["pc"]) or {}).get("shots") or {}).get("group") or ""
        row = groups.setdefault(g, {"group": g, "yes": 0, "no": 0, "incomplete": 0, "old": 0, "pcs": []})
        row[c["result"]] += 1
        if c["result"] != "yes":
            row["pcs"].append({"ip": ip, **c})
    on = set(ins.get("groups") or []) if ins.get("enabled") else set()
    rows = sorted(groups.values(), key=lambda r: (r["group"] not in on, -(r["no"] + r["incomplete"]), r["group"]))
    for r in rows:
        r["inspected"] = r["group"] in on
        r["pcs"].sort(key=lambda p: (p["result"] == "old", p["computer"].lower()))
        r["pcs"] = r["pcs"][:50]
    return {"groups": rows, "sha256": ca_sha(), "checked": len(st)}


def box_alert(now: int) -> list[dict]:
    """One wall (and email) line: PCs in an inspected group whose agent says they do not trust the CA."""
    try:
        s = ca_summary(now)
    except Exception as e:   # noqa: BLE001 - the wall still shows the rest
        print(f"agent CA: {e!r}", flush=True)
        return []
    bad = [p for r in s["groups"] if r["inspected"] for p in r["pcs"] if p["result"] in ("no", "incomplete")]
    if not bad:
        return []
    last = max(int(p.get("t") or 0) for p in bad) or now
    return [{"id": "inspect|ca-missing", "kind": "ca_missing", "level": "warning", "count": len(bad),
             "incomplete": sum(p["result"] == "incomplete" for p in bad),
             "groups": sorted({r["group"] for r in s["groups"] if r["inspected"] and (r["no"] or r["incomplete"])}),
             "first": last, "last": last}]


@router.get("/ca")
def get_ca(user: str = Depends(current_user)):
    return ca_summary()
