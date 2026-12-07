"""The sign-in page for devices the domain does not know (phones, guest laptops, personal devices): a person signs in
with their directory account at https://<box>/signin, and the device then gets their policy group, as a PC does from
its domain logon. Off unless turned on (Settings, Directory, Sign-in page).

- The password is checked by the directory itself (a bind as that person, over LDAPS / StartTLS as set up in Settings,
  Directory) and never kept. The person's groups come from the directory too.
- The binding is for this address and, when the device detector knows it, this device's network card: another device
  that gets the address later is not taken for them. It ends after the hours chosen here, at Sign out, or when the
  domain reports someone else signing in at that address.
- A computer signed in to the domain as someone else, a server, and the box's own addresses cannot use it.
- Tries are limited per address and per account (so the page cannot be used to lock accounts out in the directory).

Settings: STATE_DIR/signin.json {"enabled": false, "hours": 8}.
"""
import ipaddress
import json
import os
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .auth import ADMIN_LOG, STATE_DIR, admin_user, audit

router = APIRouter(prefix="/api/signin")
CONF = os.path.join(STATE_DIR, "signin.json")
WINDOW = 15 * 60
PER_ADDRESS = 10      # failed tries from one address in WINDOW
PER_ACCOUNT = 5       # failed tries for one account in WINDOW (well under a usual lockout threshold)
PER_MINUTE = 60       # tries from everyone
_lock = threading.Lock()
_fails: dict = {}     # "ip:..." / "user:..." -> [times]
_tries: list = []
# what the web interface's own pages may also call from any network (main.py)
OPEN_PATHS = {"/signin", "/api/signin", "/api/signin/me", "/api/signin/out", "/api/branding/public",
              "/api/branding/logo", "/static/app.css", "/static/theme.js", "/static/favicon.svg", "/static/signin.js"}


def conf() -> dict:
    d = {"enabled": False, "hours": 8}
    try:
        with open(CONF) as f:
            x = json.load(f)
        if isinstance(x, dict):
            d["enabled"] = x.get("enabled") is True
            if isinstance(x.get("hours"), int) and 1 <= x["hours"] <= 12:
                d["hours"] = x["hours"]
    except (OSError, ValueError):
        pass
    return d


def _client(request: Request) -> str:
    ip = (request.client.host if request.client else "").removeprefix("::ffff:")
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return ""


def _limited(keys: list[str], now: float) -> bool:
    with _lock:
        for k in [k for k, v in _fails.items() if not v or v[-1] < now - WINDOW]:
            del _fails[k]
        for k in keys:
            n = len([t for t in _fails.get(k, []) if t > now - WINDOW])
            if n >= (PER_ACCOUNT if k.startswith("user:") else PER_ADDRESS):
                return True
    return False


def _failed(keys: list[str], now: float) -> None:
    with _lock:
        for k in keys:
            _fails.setdefault(k, []).append(now)


def _refusal(ip: str) -> str | None:
    """Why this address may not use the sign-in page, or None."""
    from . import users
    if not ip:
        return "Your device's address is not known."
    a = ipaddress.ip_address(ip)
    if a.is_loopback or a.is_unspecified:
        return "Not from the box itself."
    if users.server_matcher()(ip):
        return "This is a server or shared computer (Users page, Servers): its people come from the domain."
    binds, _, dcs = users.snapshot()
    if ip in dcs:
        return "Not from a domain controller."
    return None


def me_for(ip: str) -> dict:
    from . import users
    c = conf()
    b = users.bindings().get(ip)
    cur = b if users.is_current(b) else None
    out = {"enabled": c["enabled"], "ip": ip, "hours": c["hours"], "signed_in": None, "domain_user": None, "group": None}
    if cur and cur.get("how") == "signin":
        out["signed_in"] = {"user": users.user_at(cur), "name": cur.get("name") or cur["user"], "until": cur.get("until"),
                            "t": cur["t"]}
    elif cur:
        out["domain_user"] = users.user_at(cur)
    try:
        out["group"] = users.why_assigned(ip).get("chosen")
    except Exception:  # noqa: BLE001 (the page still works without it)
        pass
    from . import branding
    out["theme"] = branding.load().get("theme") or ""
    return out


@router.get("/me")
def me(request: Request):
    """The sign-in page asks who this device is now."""
    return me_for(_client(request))


class SignIn(BaseModel):
    user: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


@router.post("")
def sign_in(body: SignIn, request: Request):
    from . import devices, directory, users
    c = conf()
    if not c["enabled"]:
        raise HTTPException(404, "The sign-in page is turned off.")
    ip = _client(request)
    why = _refusal(ip)
    if why:
        raise HTTPException(403, why)
    now = time.time()
    with _lock:
        _tries[:] = [t for t in _tries if t > now - 60]
        if len(_tries) >= PER_MINUTE:
            raise HTTPException(429, "Too many people are signing in at once: try again in a minute.")
        _tries.append(now)
    name = " ".join(body.user.split()).lower()
    keys = [f"ip:{ip}", f"user:{name.split('@')[0].split(chr(92))[-1]}"]
    if _limited(keys, now):
        raise HTTPException(429, "Too many wrong tries: wait 15 minutes, then try again.")
    b = users.bindings().get(ip)
    if users.is_current(b) and b.get("how") != "signin":
        raise HTTPException(409, f"This computer is signed in to the domain as {users.user_at(b)}: it already has their access.")
    try:
        who = directory.check_person(name, body.password)
    except directory.Problem as e:
        print(f"signin: {e}", flush=True)
        raise HTTPException(503, "The directory cannot be reached just now: try again later, or ask IT.")
    if not who:
        _failed(keys, now)
        raise HTTPException(401, "That user name or password is not right.")
    until = int(now) + c["hours"] * 3600
    mac = devices.Ident().mac_of.get(ip, "")
    users.bind_signin(ip, {"user": who["uid"], "domain": who["domain"], "name": who["name"], "t": int(now),
                           "until": until, "groups": who["groups"][:300], "mac": mac})
    _log(who["uid"], "device-sign-in", ip=ip, mac=mac, until=until)
    _refresh()
    return me_for(ip)


@router.post("/out")
def sign_out(request: Request):
    from . import users
    ip = _client(request)
    b = users.bindings().get(ip)
    if users.unbind_signin(ip):
        _log((b or {}).get("user", ""), "device-sign-out", ip=ip)
        _refresh()
    return me_for(ip)


def _refresh() -> None:
    """The block page's list of signed-in devices, now: a phone's sign-in sheet closes when its next check says
    online (captive networks)."""
    from . import staffstatus
    try:
        staffstatus.write()
    except Exception as e:  # noqa: BLE001 (the sign-in itself is done; the loop writes it soon)
        print(f"signin: {e}", flush=True)


def _log(user: str, action: str, **what) -> None:
    try:
        with open(os.open(ADMIN_LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": action, **what}) + "\n")
    except OSError:
        pass


# ---- Settings, Directory ----
@router.get("/settings")
def get_settings(request: Request, user: str = Depends(admin_user)):
    from . import directory, users
    now = time.time()
    binds = users.bindings()
    signed = sorted(({"ip": ip, "user": users.user_at(b), "name": b.get("name"), "t": b["t"], "until": b.get("until")}
                     for ip, b in binds.items() if b.get("how") == "signin" and users.is_current(b, now)),
                    key=lambda x: -x["t"])
    from . import extension
    host = request.headers.get("host") or ""
    url = (extension._load().get("box") or f"https://{host}").rstrip("/") + "/signin"
    from . import policy
    try:
        captive = [g["name"] for g in policy._read()[0].get("group", []) if g.get("captive")]
    except Exception:  # noqa: BLE001 (the card still works without it)
        captive = []
    return {**conf(), "directory": directory.configured(), "signed_in": signed[:200], "count": len(signed), "url": url,
            "captive": captive}


class Settings(BaseModel):
    enabled: bool
    hours: int = Field(8, ge=1, le=12)


@router.put("/settings")
def put_settings(body: Settings, request: Request, user: str = Depends(admin_user)):
    from . import directory
    if body.enabled and not directory.configured():
        raise HTTPException(422, "Set up the directory first (above): the sign-in page checks passwords there.")
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".signin-")
    with os.fdopen(fd, "w") as f:
        json.dump({"enabled": body.enabled, "hours": body.hours}, f)
    os.replace(tmp, CONF)
    # the address the block page links to: the box's name (Settings, Browser extension) or this one
    from . import extension, requests as rq
    host = request.headers.get("host") or ""
    url = (extension._load().get("box") or (f"https://{host}" if rq.HOST.fullmatch(host) else "")).rstrip("/")
    try:
        rc = rq._conf()
        if rc.get("signin_url") != url:
            rc["signin_url"] = url
            rq._write_conf(rc)
    except OSError:
        pass
    audit(user, "signin-page-on" if body.enabled else "signin-page-off", hours=body.hours)
    from . import staffstatus
    staffstatus.write()
    return get_settings(request, user)


class Out(BaseModel):
    ip: str = Field(max_length=45)


@router.post("/settings/out")
def end_one(body: Out, user: str = Depends(admin_user)):
    """End one device's sign-in (Settings)."""
    from . import users
    if not users.unbind_signin(body.ip):
        raise HTTPException(404, "That device is not signed in through the sign-in page.")
    audit(user, "device-signed-out", ip=body.ip)
    _refresh()
    return {"ok": True}
