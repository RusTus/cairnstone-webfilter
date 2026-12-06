"""Sign-in with the box's own system accounts (PAM). Admins: root, and members of `wsa-admin` or `sudo`.
Help desk (read-only): members of `wsa-viewer`. Directory accounts too, when Settings, Directory allows it
(directory.sign_in: by AD/LDAP group; they sign in as uid@domain). They can look at everything except secrets, and change nothing
except their own two-step sign-in.
Two-step sign-in (totp.py): when an account has it on, the password alone is not enough.

Sessions are random tokens in an HttpOnly, SameSite=Strict cookie, kept in a root-only file so a service
restart doesn't sign everyone out. Failed sign-ins are limited per address and per account+address.
"""
import grp
import json
import os
import secrets
import socket
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from . import webconf

DEV = os.environ.get("WSA_DEV") == "1"
STATE_DIR = os.environ.get("WSA_STATE_DIR", "/var/lib/wsa/web")
SESSIONS_FILE = os.path.join(STATE_DIR, "sessions.json")
COOKIE = "wsa_session"
SESSION_TTL = 8 * 3600  # the standard; Settings, Web interface can change it (webconf)
ADMIN_GROUPS = ("wsa-admin", "sudo")
VIEWER_GROUPS = ("wsa-viewer",)
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
MAX_FAILS, FAIL_WINDOW = 5, 15 * 60

router = APIRouter(prefix="/api/auth")
_LOCK = threading.Lock()
FAILS: dict[str, list[float]] = {}


def _load() -> dict[str, dict]:
    try:
        with open(SESSIONS_FILE) as f:
            return {k: v for k, v in json.load(f).items() if v["exp"] > time.time()}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


SESSIONS: dict[str, dict] = _load()


def _save() -> None:
    now = time.time()
    for t, s in list(SESSIONS.items()):
        if s["exp"] <= now:
            SESSIONS.pop(t, None)
    try:
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".sessions-")
        with os.fdopen(fd, "w") as f:  # (mkstemp files are 0600)
            json.dump(SESSIONS, f)
        os.replace(tmp, SESSIONS_FILE)
    except OSError:
        pass  # sessions still work in memory


def _password_ok(user: str, pw: str) -> bool:
    if DEV:
        return (user, pw) in (("admin", "admin"), ("helpdesk", "helpdesk"))
    from .pamauth import authenticate
    return authenticate(user, pw, service="login")


def _in_groups(user: str, groups: tuple[str, ...]) -> bool:
    for g in groups:
        try:
            if user in grp.getgrnam(g).gr_mem:
                return True
        except KeyError:
            pass
    return False


def is_admin(user: str) -> bool:
    if DEV:
        return user == "admin"
    return user == "root" or _in_groups(user, ADMIN_GROUPS)


def role_of(user: str) -> str | None:
    if is_admin(user):
        return "admin"
    if (DEV and user == "helpdesk") or (not DEV and _in_groups(user, VIEWER_GROUPS)):
        return "viewer"
    return None


def audit(user: str, action: str, **what) -> None:
    try:
        with open(os.open(ADMIN_LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": action, **what}) + "\n")
    except OSError:
        pass


def _client(request: Request) -> str:
    return request.client.host if request.client else "?"


def _check_and_count(keys: tuple[str, ...]) -> None:
    """Count the attempt before checking the password, so parallel requests can't slip past the limit."""
    now = time.time()
    with _LOCK:
        if len(FAILS) > 10000:  # drop only what has expired (clearing all would end every lock-out)
            for k in [k for k, v in FAILS.items() if not v or now - v[-1] >= FAIL_WINDOW]:
                del FAILS[k]
        for k in keys:
            recent = [t for t in FAILS.get(k, []) if now - t < FAIL_WINDOW]
            FAILS[k] = recent
            # per account from any address: a higher limit (someone taking over many addresses on the LAN)
            if len(recent) >= (MAX_FAILS * 10 if k.startswith("acct:") else MAX_FAILS):
                wait = int((recent[0] + FAIL_WINDOW - now) // 60) + 1
                raise HTTPException(429, f"Too many failed attempts. Try again in {wait} minute(s).")
        for k in keys:
            FAILS[k].append(now)


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)
    code: str = Field(default="", max_length=20)


@router.post("/login")
def login(body: Login, request: Request, response: Response):
    if request.headers.get("x-wsa") != "1":
        raise HTTPException(403, "Missing request header.")
    ip = _client(request)
    user = body.username.strip()
    keys = (f"ip:{ip}", f"u:{user.lower()}|{ip}", f"acct:{user.lower()}")
    _check_and_count(keys)
    role = role_of(user) if _password_ok(user, body.password) else None
    if not role:
        # Settings, Directory: a directory account in the administrators or help desk group (signs in as uid@domain)
        from . import directory
        got = directory.sign_in(user, body.password)
        if got:
            user, role = got
    if not role:
        # same answer for both: don't reveal which accounts exist or are admins
        audit(user, "sign-in", ok=False, ip=ip)
        time.sleep(1)
        raise HTTPException(401, "Wrong user name or password, or not an administrator.")
    from . import totp
    if totp.enabled(user):
        if not body.code.strip():
            with _LOCK:  # the password was right: this attempt does not count, the code comes next
                for k in keys:
                    if FAILS.get(k):
                        FAILS[k].pop()
            return {"need_code": True}
        if not totp.check(user, body.code):
            audit(user, "sign-in", ok=False, ip=ip, why="wrong code")
            time.sleep(1)
            raise HTTPException(401, "Wrong code. Use the newest code from the app, or a recovery code.")
    with _LOCK:
        for k in keys:
            FAILS.pop(k, None)
        token = secrets.token_urlsafe(32)
        ttl = webconf.load()["session_hours"] * 3600
        SESSIONS[token] = {"user": user, "ip": ip, "exp": time.time() + ttl, "seen": time.time(), "role": role}
        _save()
    audit(user, "sign-in", ok=True, ip=ip, role=role)
    if role == "admin":
        from . import requests as reqs
        reqs.note_admin_url(request.headers.get("host") or "")
    response.set_cookie(COOKIE, token, max_age=ttl, httponly=True, samesite="strict",
                        secure=not DEV, path="/")
    return {"user": user}


ROLE_RECHECK = 120  # seconds


def _session(request: Request) -> dict | None:
    s = SESSIONS.get(request.cookies.get(COOKIE, ""))
    now = time.time()
    if not s or s["exp"] <= now:
        return None
    idle = webconf.load()["idle_minutes"] * 60
    if idle and now - s.get("seen", now) > idle:
        return None  # signed out for being idle (Settings, Web interface)
    # only what the person does counts as activity: changes, and pages that say someone clicked or typed in the
    # last moments (X-WSA-Active) - not the refreshes an open tab makes by itself every 15-30 s, or a forgotten
    # tab would never sign out
    if getattr(request, "method", "GET") not in ("GET", "HEAD") or request.headers.get("x-wsa-active") == "1":
        s["seen"] = now  # (kept in memory; after a restart the idle time starts again)
    # an account on the box taken out of the admin or help desk group (or removed) loses its sessions within
    # minutes, not at the end of the day (directory accounts are checked by the directory at each sign-in)
    if "@" not in s["user"] and now - s.get("checked", 0) > ROLE_RECHECK:
        role = role_of(s["user"])
        if role != s.get("role", "admin"):
            with _LOCK:
                SESSIONS.pop(request.cookies.get(COOKIE, ""), None)
            return None
        s["checked"] = now
    return s


def any_user(request: Request) -> str:
    """Dependency: anyone signed in, help desk included (only for their own account's settings)."""
    s = _session(request)
    if not s:
        raise HTTPException(401, "Not signed in.")
    if request.method not in ("GET", "HEAD") and request.headers.get("x-wsa") != "1":
        raise HTTPException(403, "Missing request header.")
    return s["user"]


def current_user(request: Request) -> str:
    """Dependency: the signed-in user (401 otherwise). Help desk accounts can only read. State-changing requests
    must also carry the X-WSA header, which other sites' pages cannot add (with SameSite=Strict, a second guard
    against CSRF)."""
    user = any_user(request)
    if request.method not in ("GET", "HEAD") and _session(request).get("role", "admin") != "admin":
        raise HTTPException(403, "This account can look but not change anything (help desk).")
    return user


def admin_user(request: Request) -> str:
    """Dependency: an administrator, also for reading (things that hold secrets)."""
    user = any_user(request)
    if _session(request).get("role", "admin") != "admin":
        raise HTTPException(403, "Only administrators can see this.")
    return user


def session_role(request: Request) -> str | None:
    """The signed-in account's role ("admin" or "helpdesk"), or None."""
    s = _session(request)
    return s.get("role", "admin") if s else None


def session_user(request: Request) -> str | None:
    """The signed-in user, or None (no error): for pages that also work without signing in."""
    s = _session(request)
    return s["user"] if s else None


@router.post("/logout")
def logout(request: Request, response: Response, user: str = Depends(any_user)):
    with _LOCK:
        SESSIONS.pop(request.cookies.get(COOKIE, ""), None)
        _save()
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(request: Request, user: str = Depends(any_user)):
    from . import setup, totp
    return {"user": user, "role": _session(request).get("role", "admin"), "totp": totp.enabled(user),
            "setup_done": setup.done()}


# ---- two-step sign-in (each account sets up its own) ----
class Code(BaseModel):
    code: str = Field(max_length=20)


@router.get("/totp")
def totp_info(user: str = Depends(any_user)):
    from . import totp
    return totp.info(user)


@router.post("/totp/start")
def totp_start(user: str = Depends(any_user)):
    from . import totp
    if totp.enabled(user):
        raise HTTPException(409, "Two-step sign-in is already on. Turn it off first to move it to another app.")
    return totp.start(user, "Web filter " + socket.gethostname())


@router.post("/totp/confirm")
def totp_confirm(body: Code, user: str = Depends(any_user)):
    from . import totp
    codes = totp.confirm(user, body.code)
    if codes is None:
        raise HTTPException(422, "That code does not match. Check the phone's time, and type the newest code.")
    audit(user, "two-step sign-in", what="on")
    return {"recovery": codes}


@router.post("/totp/off")
def totp_off(body: Code, user: str = Depends(any_user)):
    from . import totp
    if not totp.check(user, body.code):
        raise HTTPException(422, "Wrong code.")
    totp.remove(user)
    audit(user, "two-step sign-in", what="off")
    return {"ok": True}


class Account(BaseModel):
    user: str = Field(max_length=128)


@router.post("/totp/reset")
def totp_reset(body: Account, request: Request, user: str = Depends(current_user)):
    """An administrator turns it off for someone who lost their phone (they set it up again)."""
    from . import totp
    if role_of(user) != "admin" and SESSIONS.get(request.cookies.get(COOKIE, ""), {}).get("role") != "admin":
        raise HTTPException(403, "Only administrators can do this.")
    totp.remove(body.user)
    audit(user, "two-step sign-in", what="reset", account=body.user)
    return {"ok": True}


def accounts() -> list[dict]:
    """Who can sign in: administrators and help desk, by group."""
    from . import totp
    out = {}
    if DEV:
        names = {"admin": "admin", "helpdesk": "viewer"}
    else:
        names = {"root": "admin"}
        for groups, role in ((VIEWER_GROUPS, "viewer"), (ADMIN_GROUPS, "admin")):
            for g in groups:
                try:
                    for m in grp.getgrnam(g).gr_mem:
                        names[m] = role
                except KeyError:
                    pass
    for n, role in sorted(names.items()):
        out[n] = {"user": n, "role": role, "totp": totp.enabled(n)}
    # directory accounts that have signed in (their role comes from their groups at each sign-in)
    for n, r in sorted(_seen_directory().items()):
        out.setdefault(n, {"user": n, "role": r, "totp": totp.enabled(n), "directory": True})
    return list(out.values())


def _seen_directory() -> dict[str, str]:
    seen = {}
    try:
        with open(ADMIN_LOG) as f:
            for line in f:
                if '"sign-in"' in line and "@" in line:
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    if r.get("ok") and "@" in r.get("user", "") and r.get("role"):
                        seen[r["user"]] = r["role"]
    except OSError:
        pass
    return seen


@router.get("/accounts")
def get_accounts(user: str = Depends(admin_user)):
    from . import directory
    d = directory.load()
    return {"accounts": accounts(), "directory": {"signin": d["signin"], "admin_groups": d["admin_groups"],
                                                  "viewer_groups": d["viewer_groups"]}}
