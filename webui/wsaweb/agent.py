"""Settings, Agent: the Cairnstone Agent for Windows and macOS (agent/, in Go; Macs: agentmac.py), which tells this box which programs are in front
on each PC, for how long, and whether the person is at the keyboard (idle and locked time apart). The browser
extension sees only the browser; the agent sees every program. Never keystrokes, the clipboard, files, the camera
or the microphone. See docs/PLAN-AGENT.md.

How a PC joins: the installer (wsa-agent.exe install --box ... --token ..., from a Group Policy startup script) is
given the enrolment token from this page. On its first start the service trades it for the PC's own id and key
(POST /api/agent/enrol); every report carries those (POST /api/agent/events). One PC can be turned off by itself, and
a new token makes the old one useless for new PCs (enrolled PCs keep their own keys).

Reports: LOG_DIR/apps.jsonl (rotated with the other logs), one line per user, program and minute:
{t, ip, pc, computer, user, app, path, title?, active, idle, locked, browser?}. The user is the one Windows says is
signed in to that session (the service asks Windows, not the user's own process).

Timeline: LOG_DIR/timeline.jsonl (rotated too), one line per stretch of time with the same program and window in front
and the same state, to the second: {s, e, ip, pc, computer, user, app?, title?, st: a|i|l, browser?}. Agents before
the timeline send only the minute records; Usage for a person then draws the day from those.

Same person as: a Mac's own account (MAC-0107\\pat) can be joined to the person's domain name (EXAMPLE\\psmith), kept in
STATE_DIR/agent-same.json; every view reads the records with that name (so it can be changed or undone at any time).

A PC that has not reported for `silent_days` shows as "Agent silent": removed, broken, or off the network.
The program itself comes from the box's own update (built by CI): AGENT_DIR/wsa-agent-{amd64,arm64}.exe.
"""
import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit, current_user

router = APIRouter(prefix="/api/agent")
CONF = os.path.join(STATE_DIR, "agent.json")
PCS = os.path.join(STATE_DIR, "agent-pcs.json")
SAME = os.path.join(STATE_DIR, "agent-same.json")
APPS = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "apps.jsonl")
TIMELINE = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "timeline.jsonl")
STATES = ("a", "i", "l")   # a timeline segment: at the keyboard, idle, locked
AGENT_DIR = os.environ.get("WSA_AGENT_DIR", "/usr/local/lib/wsa/agent")
ARCHES = ("amd64", "arm64")
MAX_BODY = 2 << 20
READ_MAX = 64 << 20
BOX_RE = re.compile(r"https://[A-Za-z0-9.-]+(:\d{1,5})?")
ID_RE = re.compile(r"[0-9a-f]{32}")
APP_RE = re.compile(r"[\w .$@()+\-]{1,100}")
APP_ODD = re.compile(r"[^\w .$@()+\-]")
NAME_RE = re.compile(r"[\w][\w .$@\\-]{0,99}")
_LOCK = threading.Lock()


# ---- settings ----
def _load() -> dict:
    try:
        with open(CONF) as f:
            d = json.load(f)
        if not isinstance(d, dict):
            return {}
    except (OSError, ValueError):
        return {}
    if not isinstance(d.get("box", ""), str) or (d.get("box") and not BOX_RE.fullmatch(d["box"])):
        d["box"] = ""
    return d


def _write(path: str, d: dict, prefix: str) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=prefix)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, path)


def settings(d: dict | None = None) -> dict:
    d = _load() if d is None else d
    return {"enabled": bool(d.get("enabled")), "box": d.get("box", ""), "titles": d.get("titles", True) is not False,
            "silent_days": int(d.get("silent_days", 2)), "auto_update": d.get("auto_update", True) is not False}


def _pcs() -> dict:
    try:
        with open(PCS) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _hash(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def program_version() -> str:
    try:
        with open(os.path.join(AGENT_DIR, "version")) as f:
            return f.read().strip()[:40]
    except OSError:
        return ""


def program(arch: str, sign: bool = True) -> tuple[str, dict] | None:
    """(path, details) of the agent program for an architecture: the signed copy when the box has a certificate,
    else the program as it came with the box's update."""
    p = os.path.join(AGENT_DIR, f"wsa-agent-{arch}.exe")
    if arch not in ARCHES or not os.path.isfile(p):
        return None
    ver = program_version()
    if sign:
        from . import agentsign
        s = agentsign.signed(p, arch, ver)
        if s:
            return s[0], {**s[1], "signed": True}
    return p, {"version": ver, "size": os.path.getsize(p), "signed": False}


def signed_ready(arch: str) -> tuple[str, dict] | None:
    """The signed copy if it is ready for the current program; if not, it is made in the background (signing can
    take a while: never inside a PC's report)."""
    from . import agentsign
    inf = agentsign.info()
    src = os.path.join(AGENT_DIR, f"wsa-agent-{arch}.exe")
    if not inf or arch not in ARCHES or not os.path.isfile(src):
        return None
    dst = os.path.join(agentsign.SIGNED_DIR, f"wsa-agent-{arch}.exe")
    try:
        with open(dst + ".json") as f:
            m = json.load(f)
        st = os.stat(src)
        if (m.get("version") == program_version() and m.get("thumbprint") == inf["thumbprint"]
                and m.get("src_size") == st.st_size and m.get("src_mtime") == int(st.st_mtime) and os.path.isfile(dst)):
            return dst, {**m, "signed": True}
    except (OSError, ValueError):
        pass
    if not _SIGNING.locked():
        threading.Thread(target=_sign_bg, args=(arch,), daemon=True).start()
    return None


_SIGNING = threading.Lock()


def _sign_bg(arch: str) -> None:
    if _SIGNING.acquire(blocking=False):
        try:
            program(arch)
        finally:
            _SIGNING.release()


def programs() -> dict:
    """The agent programs this box can hand out (from its own update), with their version (not signed here: the
    page must not wait for signing)."""
    from . import agentsign
    out = {}
    inf = agentsign.info()
    for a in ARCHES:
        r = program(a, sign=False)
        if r:
            p = os.path.join(agentsign.SIGNED_DIR, f"wsa-agent-{a}.exe.json")
            try:
                with open(p) as f:
                    m = json.load(f)
                signed = bool(inf) and m.get("version") == r[1]["version"] and m.get("thumbprint") == inf["thumbprint"]
            except (OSError, ValueError):
                signed = False
            out[a] = {"size": r[1]["size"], "version": r[1]["version"], "signed": signed}
    return out


def _vt(v: str) -> tuple | None:
    parts = (v or "").split(".")
    if not 1 <= len(parts) <= 4 or not all(p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts)


def newer(a: str, b: str) -> bool:
    """Version a is later than b (plain dotted numbers only: "dev" or "ci" never update)."""
    x, y = _vt(a), _vt(b)
    if x is None or y is None:
        return False
    n = max(len(x), len(y))
    return x + (0,) * (n - len(x)) > y + (0,) * (n - len(y))


def offer(pc_version: str, arch: str, d: dict) -> dict | None:
    """The update to offer a PC: only a signed program (the agent takes no other), only a newer one."""
    if not settings(d)["auto_update"] or not newer(program_version(), pc_version):
        return None
    if arch.startswith("mac-"):   # a Mac checks the signature itself (the same certificate as its own)
        from . import agentmac
        m = agentmac.program()
        return {"version": m["version"], "arch": "mac", "sha256": m["sha256"], "size": m["size"]} if m and m["version"] else None
    if arch not in ARCHES:
        return None
    r = signed_ready(arch)
    if not r:
        return None
    return {"version": r[1]["version"], "arch": arch, "sha256": r[1]["sha256"], "size": r[1]["size"]}


def _said(v, max_len: int = 100) -> str:
    v = (v if isinstance(v, str) else "").strip()[:max_len]
    return v if NAME_RE.fullmatch(v) else ""


def pc_list(now: float | None = None) -> list[dict]:
    now = now or time.time()
    st = settings()
    latest = program_version()
    out = []
    for pid, p in _pcs().items():
        last = p.get("last", 0)
        out.append({"id": pid, "computer": p.get("computer", ""), "user": p.get("user", ""), "ip": p.get("ip", ""),
                    "version": p.get("version", ""), "first": p.get("first"), "last": last or None,
                    "off": bool(p.get("off")), "os": "mac" if str(p.get("arch", "")).startswith("mac-") else "windows",
                    "behind": newer(latest, p.get("version", "")),
                    "shots": p.get("shots") if isinstance(p.get("shots"), dict) else None,
                    "screen_off": sorted(u for u, v in (p.get("screen") or {}).items() if v == "off"),
                    "silent": not p.get("off") and now - (last or p.get("first", now)) > st["silent_days"] * 86400})
    out.sort(key=lambda x: (x["computer"].lower(), x["id"]))
    return out


@router.get("")
def get_agent(request: Request, user: str = Depends(admin_user)):
    d = _load()
    host = request.headers.get("host", "")
    from . import agentmac, agentsign
    pcs = pc_list()
    same = _same()
    mac_users = sorted({u for p in _pcs().values() if str(p.get("arch", "")).startswith("mac-")
                        for u in p.get("users", [])}, key=str.lower)
    return {**settings(d), "token": d.get("token", ""), "programs": programs(), "pcs": pcs, "mac": agentmac.program(),
            "same": [{"user": u, "person": v} for u, v in sorted(same.items())],
            "mac_users": [u for u in mac_users if u.lower() not in same],
            "signing": agentsign.info(), "latest": program_version(),
            "suggested_box": f"https://{host}" if host and BOX_RE.fullmatch(f"https://{host}") else ""}


class Settings(BaseModel):
    enabled: bool
    box: str = Field("", max_length=300)
    titles: bool = True
    silent_days: int = Field(2, ge=1, le=60)
    auto_update: bool = True


@router.put("")
def put_agent(body: Settings, user: str = Depends(admin_user)):
    box = body.box.strip().rstrip("/")
    if box and not BOX_RE.fullmatch(box):
        raise HTTPException(422, "Give the address as https://name or https://name:port (the name PCs use for this box).")
    if body.enabled and not box:
        raise HTTPException(422, "Give the box's address PCs use first.")
    with _LOCK:
        d = _load()
        d.update(enabled=body.enabled, box=box, titles=body.titles, silent_days=body.silent_days,
                 auto_update=body.auto_update)
        if body.enabled and not d.get("token"):
            d["token"] = secrets.token_urlsafe(24)
        _write(CONF, d, ".agent-")
    audit(user, "agent-settings", enabled=body.enabled, box=box, titles=body.titles, silent_days=body.silent_days,
          auto_update=body.auto_update)
    return settings()


@router.post("/token")
def new_token(user: str = Depends(admin_user)):
    """A new enrolment token: the old one no longer enrols new PCs (enrolled PCs keep their own keys)."""
    with _LOCK:
        d = _load()
        d["token"] = secrets.token_urlsafe(24)
        _write(CONF, d, ".agent-")
    audit(user, "agent-token")
    return {"token": d["token"]}


class PcOff(BaseModel):
    off: bool


@router.put("/pcs/{pid}")
def pc_off(pid: str, body: PcOff, user: str = Depends(admin_user)):
    """Turn one PC off (its reports are no longer kept; it forgets nothing on its own), or back on."""
    with _LOCK:
        pcs = _pcs()
        if pid not in pcs:
            raise HTTPException(404, "No such PC.")
        pcs[pid]["off"] = body.off
        _write(PCS, pcs, ".agent-pcs-")
    audit(user, "agent-pc-off" if body.off else "agent-pc-on", pc=pid, computer=pcs[pid].get("computer"))
    return {"ok": True}


@router.delete("/pcs/{pid}")
def pc_forget(pid: str, user: str = Depends(admin_user)):
    """Forget a PC (taken out of service). If it still runs the agent, it enrols again with the token."""
    with _LOCK:
        pcs = _pcs()
        p = pcs.pop(pid, None)
        if p is None:
            raise HTTPException(404, "No such PC.")
        _write(PCS, pcs, ".agent-pcs-")
    from . import agentident
    agentident.forget(pid)
    audit(user, "agent-pc-forget", pc=pid, computer=p.get("computer"))
    return {"ok": True}


@router.get("/download/{arch}")
def download(arch: str, user: str = Depends(admin_user)):
    if arch not in ARCHES:
        raise HTTPException(404, "No such program.")
    r = program(arch)
    if not r:
        raise HTTPException(404, "This box has no agent program yet: update the box (Settings, Updates).")
    audit(user, "agent-download", arch=arch, signed=r[1]["signed"])
    return FileResponse(r[0], media_type="application/vnd.microsoft.portable-executable", filename="wsa-agent.exe")


@router.get("/startup.cmd")
def startup_cmd(user: str = Depends(admin_user)):
    """The Group Policy computer startup script: installs or updates the agent from a share, quietly."""
    d = _load()
    st = settings(d)
    if not st["box"] or not d.get("token"):
        raise HTTPException(409, "Turn the agent on and give the box's address first.")
    text = ("@echo off\r\n"
            "rem Cairnstone Agent: install or update (Group Policy, Computer Configuration, Windows Settings,\r\n"
            "rem Scripts, Startup). Put wsa-agent.exe next to this file on a share the computers can read.\r\n"
            f"\"%~dp0wsa-agent.exe\" install --box {st['box']} --token {d['token']}\r\n")
    audit(user, "agent-startup-script")
    return PlainTextResponse(text, headers={"Content-Disposition": 'attachment; filename="cairnstone-agent.cmd"'})


# ---- from the PCs ----
_RATE: dict = {}


def _rate(ip: str, per_hour: int) -> None:
    now = time.time()
    hits = [t for t in _RATE.get(ip, []) if t > now - 3600]
    if len(hits) >= per_hour:
        raise HTTPException(429, "Too many, try later.")
    hits.append(now)
    _RATE[ip] = hits
    if len(_RATE) > 10000:
        for k in [k for k, v in _RATE.items() if not v or v[-1] < now - 3600]:
            del _RATE[k]


class Enrol(BaseModel):
    computer: str = Field("", max_length=200)
    version: str = Field("", max_length=40)


@router.post("/enrol")
def enrol(request: Request, body: Enrol):
    """A PC's own id and key, for the token the installer was given."""
    d = _load()
    ip = request.client.host if request.client else ""
    tok = request.headers.get("x-wsa-agent-token", "")
    if not d.get("enabled") or not d.get("token") or not secrets.compare_digest(tok, d["token"]):
        raise HTTPException(403, "Not accepted.")
    _rate(ip, 30)
    _rate("*", 3000)
    pid, key, now = secrets.token_hex(16), secrets.token_urlsafe(32), int(time.time())
    with _LOCK:
        pcs = _pcs()
        if len(pcs) >= 20000:
            raise HTTPException(507, "Too many PCs.")
        pcs[pid] = {"key": _hash(key), "computer": _said(body.computer), "version": _said(body.version, 40),
                    "ip": ip, "first": now, "last": now}
        _write(PCS, pcs, ".agent-pcs-")
    return {"id": pid, "key": key, "titles": settings(d)["titles"]}


def _num(v, hi: int) -> int:
    try:
        return max(0, min(hi, int(v)))
    except (TypeError, ValueError):
        return 0


def authed(request: Request) -> tuple[str, dict, dict]:
    """The PC sending (its id and record) and the settings, or 401 (unknown key) / 403 (off)."""
    d = _load()
    if not d.get("enabled"):
        raise HTTPException(403, "Not accepted.")
    pid, key = request.headers.get("x-wsa-agent", ""), request.headers.get("x-wsa-key", "")
    pcs = _pcs()
    p = pcs.get(pid) if ID_RE.fullmatch(pid) else None
    if not p or not secrets.compare_digest(_hash(key), p.get("key", "")):
        raise HTTPException(401, "Unknown key.")
    if p.get("off"):
        raise HTTPException(403, "Turned off.")
    return pid, p, d


@router.post("/events")
async def events(request: Request):
    pid, p, d = authed(request)
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise HTTPException(413, "Too large.")
    try:
        body = json.loads(raw)
        sessions = body["sessions"]
        assert isinstance(sessions, list)
    except (ValueError, KeyError, TypeError, AssertionError):
        raise HTTPException(422, "Not understood.")
    ip = request.client.host if request.client else ""
    now = time.time()
    titles = settings(d)["titles"]
    computer = _said(body.get("computer")) or p.get("computer", "")
    from . import shots
    lines, segs, last_user, users, screen, mine = [], [], "", [], {}, {}
    for s in sessions[:50]:
        if not isinstance(s, dict) or not isinstance(s.get("records"), list):
            continue
        user = _said(s.get("user"))
        if user and s.get("screen") in ("on", "off"):
            screen[user] = s["screen"]
        for r in s["records"][:5000]:
            if not isinstance(r, dict):
                continue
            t = _num(r.get("t"), 1 << 40)
            if not now - 14 * 86400 < t < now + 300:
                continue
            app = str(r.get("app") or "")[:100]
            if "/" in app or "\\" in app:
                continue
            app = APP_ODD.sub("_", app)   # a Mac app's name may hold an apostrophe or an ampersand
            rec = {"t": t, "ip": ip, "pc": pid, "computer": computer, "user": user, "app": app.lower(),
                   "active": _num(r.get("active"), 60), "idle": _num(r.get("idle"), 60),
                   "locked": _num(r.get("locked"), 60)}
            if path := str(r.get("path") or "")[:300]:
                rec["path"] = path
            if titles and (title := " ".join(str(r.get("title") or "").split())[:300]):
                rec["title"] = title
            if r.get("browser"):
                rec["browser"] = True
            lines.append(json.dumps(rec, separators=(",", ":")) + "\n")
        for g in (s.get("segments") if isinstance(s.get("segments"), list) else [])[:2000]:
            if not isinstance(g, dict) or g.get("st") not in STATES:
                continue
            a, b = _num(g.get("s"), 1 << 40), _num(g.get("e"), 1 << 40)
            if not (now - 14 * 86400 < a < b <= now + 300) or b - a > 3 * 3600:
                continue
            app = "" if g["st"] == "l" else str(g.get("app") or "")[:100]
            if "/" in app or "\\" in app:
                continue
            seg = {"s": a, "e": b, "ip": ip, "pc": pid, "computer": computer, "user": user, "st": g["st"]}
            if app:
                seg["app"] = APP_ODD.sub("_", app).lower()
            if titles and app and (title := " ".join(str(g.get("title") or "").split())[:300]):
                seg["title"] = title
            if g.get("browser") and app:
                seg["browser"] = True
            if g.get("kept") and g["st"] == "i":
                seg["kept"] = True   # idle, though input kept the PC looking used (a jiggler)
            for k in ("keys", "clicks", "scrolls", "moves"):   # counts only, never which keys
                if n := _num(g.get(k), 100_000):
                    seg[k] = n
            segs.append(json.dumps(seg, separators=(",", ":")) + "\n")
            if user:
                mine.setdefault(user, []).append(seg)
        last_user = user or last_user
        if user and user not in users:
            users.append(user)
    if lines:
        os.makedirs(os.path.dirname(APPS), exist_ok=True)
        with _LOCK, open(APPS, "a") as f:
            f.write("".join(lines))
    if segs:
        os.makedirs(os.path.dirname(TIMELINE), exist_ok=True)
        with _LOCK, open(TIMELINE, "a") as f:
            f.write("".join(segs))
    # screenshots: by the PC's policy group, or a screenshot group the PC or the person on it is in
    shot_user = last_user or p.get("user", "")
    told = shots.told(ip, computer, shot_user)
    # remember where and when it was last heard from (written when that changes, or every few minutes)
    arch = _said(body.get("arch"), 20)
    known = p.get("users", [])
    new_users = [u for u in users if u not in known]
    if now - p.get("last", 0) > 300 or p.get("ip") != ip or (last_user and p.get("user") != last_user) \
            or p.get("version") != _said(body.get("version"), 40) or p.get("computer") != computer \
            or p.get("arch", "") != arch or new_users \
            or any((p.get("screen") or {}).get(u) != v for u, v in screen.items()) or p.get("shots") != told:
        with _LOCK:
            pcs = _pcs()
            if pid in pcs:
                pcs[pid].update(last=int(now), ip=ip, computer=computer, version=_said(body.get("version"), 40),
                                arch=arch, users=(known + new_users)[-20:], shots=told,
                                **({"user": last_user} if last_user else {}))
                if screen:
                    sc = {u: v for u, v in (pcs[pid].get("screen") or {}).items() if u in pcs[pid]["users"]}
                    pcs[pid]["screen"] = {**sc, **screen}
                _write(PCS, pcs, ".agent-pcs-")
    out = {"titles": titles, "kept": len(lines), "shots": shots.for_pc(ip, told["group"], computer, shot_user)}
    if mine and out["shots"]:   # screenshots by what is on screen (per group, off unless turned on)
        from . import onscreen
        try:
            if ask := onscreen.asks(ip, told["group"], shots.effective(told["group"], computer, shot_user)[0], mine, now):
                out["shoot"] = ask
        except Exception as x:   # noqa: BLE001 - never lose the report over it
            print(f"onscreen: {x}", flush=True)
    if up := offer(_said(body.get("version"), 40), str(body.get("arch") or ""), d):
        out["update"] = up
    return out


@router.get("/update/{arch}")
def update(arch: str, request: Request):
    """The signed agent program, for a PC updating itself (it checks the checksum and the signature)."""
    pid, p, d = authed(request)
    _rate("upd:" + pid, 6)
    if arch == "mac":
        from . import agentmac
        if not agentmac.program():
            raise HTTPException(404, "No Mac agent on this box.")
        return FileResponse(agentmac.program_file(), media_type="application/octet-stream", filename="wsa-agent")
    r = signed_ready(arch)
    if not r:
        raise HTTPException(404, "No signed update.")
    return FileResponse(r[0], media_type="application/octet-stream", filename="wsa-agent.exe")


# ---- the views ----
def _tail(path: str = "") -> list[dict]:
    """The newest lines of the agent's records (or, given TIMELINE, its timeline), with Same person as applied."""
    try:
        with open(path or APPS, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - READ_MAX))
            data = f.read()
    except OSError:
        return []
    lines = data.split(b"\n")
    if size > READ_MAX:
        lines = lines[1:]
    same = _same()
    out = []
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if same and isinstance(r, dict) and (u := r.get("user")) and (to := same.get(str(u).lower())):
            r["user"] = to
        out.append(r)
    return out


# ---- same person as ----
def _same() -> dict:
    """lower-case Mac user -> the person's domain name."""
    try:
        with open(SAME) as f:
            d = json.load(f)
        return {k.lower(): v for k, v in d.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


class Same(BaseModel):
    user: str = Field(min_length=1, max_length=100)
    person: str = Field("", max_length=100)   # "" undoes it


@router.put("/same")
def put_same(body: Same, user: str = Depends(admin_user)):
    """Join a Mac's own account to the person's domain name (for Usage for a person and the work score)."""
    mac_user, person = _said(body.user), _said(body.person)
    if not mac_user:
        raise HTTPException(422, "Not a user name.")
    if body.person.strip() and not person:
        raise HTTPException(422, "Give the person as DOMAIN\\name or name.")
    with _LOCK:
        d = _same()
        if person and person.lower() != mac_user.lower():
            if mac_user.lower() not in d and len(d) >= 5000:
                raise HTTPException(422, "Too many.")
            d[mac_user.lower()] = person
        else:
            d.pop(mac_user.lower(), None)
        _write(SAME, d, ".agent-same-")
    audit(user, "agent-same", mac_user=mac_user, person=person or "-")
    return {"same": [{"user": u, "person": v} for u, v in sorted(d.items())]}


def apps(hours: int, ip: str = "", now: float | None = None, records: list[dict] | None = None) -> dict:
    """Time per program for one device (or all): active, idle and locked seconds, the people, the newest titles."""
    since = (now or time.time()) - hours * 3600
    by: dict[str, dict] = {}
    tot = {"active": 0, "idle": 0, "locked": 0}
    users: dict[str, int] = {}
    for r in records if records is not None else _tail():
        if r.get("t", 0) < since or (ip and r.get("ip") != ip):
            continue
        for k in tot:
            tot[k] += r.get(k, 0)
        if r.get("user"):
            users[r["user"]] = users.get(r["user"], 0) + r.get("active", 0)
        if not r.get("app"):
            continue
        a = by.setdefault(r["app"], {"app": r["app"], "active": 0, "idle": 0, "browser": bool(r.get("browser")),
                                     "titles": {}})
        a["active"] += r.get("active", 0)
        a["idle"] += r.get("idle", 0)
        if r.get("title") and r.get("active"):
            a["titles"][r["title"]] = a["titles"].get(r["title"], 0) + r["active"]
    top = sorted(by.values(), key=lambda a: -(a["active"] + a["idle"]))[:25]
    from .appcat import table
    cat = table()
    for a in top:
        a["category"] = cat.get(a["app"], "")
        a["titles"] = [{"title": t, "active": s} for t, s in sorted(a["titles"].items(), key=lambda x: -x[1])[:5]]
    return {"hours": hours, "apps": top, "totals": tot,
            "users": [{"user": u, "active": s} for u, s in sorted(users.items(), key=lambda x: -x[1])]}


@router.get("/apps")
def get_apps(hours: int = Query(24, ge=1, le=720), ip: str = Query("", max_length=45), user: str = Depends(current_user)):
    pcs = [p for p in pc_list() if not ip or p["ip"] == ip]
    return {**apps(hours, ip), "pcs": pcs, "enabled": settings()["enabled"]}
