"""Sign-in with the box's own system accounts (PAM). Admins: root, and members of `wsa-admin` or `sudo`.

Sessions are random tokens in an HttpOnly, SameSite=Strict cookie, kept in a root-only file so a service
restart doesn't sign everyone out. Failed sign-ins are limited per address and per account+address.
"""
import grp
import json
import os
import secrets
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

DEV = os.environ.get("WSA_DEV") == "1"
STATE_DIR = os.environ.get("WSA_STATE_DIR", "/var/lib/wsa/web")
SESSIONS_FILE = os.path.join(STATE_DIR, "sessions.json")
COOKIE = "wsa_session"
SESSION_TTL = 8 * 3600
ADMIN_GROUPS = ("wsa-admin", "sudo")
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
        return user == "admin" and pw == "admin"
    from .pamauth import authenticate
    return authenticate(user, pw, service="login")


def is_admin(user: str) -> bool:
    if DEV or user == "root":
        return True
    for g in ADMIN_GROUPS:
        try:
            if user in grp.getgrnam(g).gr_mem:
                return True
        except KeyError:
            pass
    return False


def _client(request: Request) -> str:
    return request.client.host if request.client else "?"


def _check_and_count(keys: tuple[str, ...]) -> None:
    """Count the attempt before checking the password, so parallel requests can't slip past the limit."""
    now = time.time()
    with _LOCK:
        if len(FAILS) > 10000:
            FAILS.clear()
        for k in keys:
            recent = [t for t in FAILS.get(k, []) if now - t < FAIL_WINDOW]
            FAILS[k] = recent
            if len(recent) >= MAX_FAILS:
                wait = int((recent[0] + FAIL_WINDOW - now) // 60) + 1
                raise HTTPException(429, f"Too many failed attempts. Try again in {wait} minute(s).")
        for k in keys:
            FAILS[k].append(now)


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


@router.post("/login")
def login(body: Login, request: Request, response: Response):
    if request.headers.get("x-wsa") != "1":
        raise HTTPException(403, "Missing request header.")
    ip = _client(request)
    user = body.username.strip()
    keys = (f"ip:{ip}", f"u:{user.lower()}|{ip}")
    _check_and_count(keys)
    if not _password_ok(user, body.password) or not is_admin(user):
        # same answer for both: don't reveal which accounts exist or are admins
        time.sleep(1)
        raise HTTPException(401, "Wrong user name or password, or not an administrator.")
    with _LOCK:
        for k in keys:
            FAILS.pop(k, None)
        token = secrets.token_urlsafe(32)
        SESSIONS[token] = {"user": user, "ip": ip, "exp": time.time() + SESSION_TTL}
        _save()
    response.set_cookie(COOKIE, token, max_age=SESSION_TTL, httponly=True, samesite="strict",
                        secure=not DEV, path="/")
    return {"user": user}


def current_user(request: Request) -> str:
    """Dependency: the signed-in admin (401 otherwise). State-changing requests must also carry the
    X-WSA header, which other sites' pages cannot add (with SameSite=Strict, a second guard against CSRF)."""
    user = session_user(request)
    if not user:
        raise HTTPException(401, "Not signed in.")
    if request.method not in ("GET", "HEAD") and request.headers.get("x-wsa") != "1":
        raise HTTPException(403, "Missing request header.")
    return user


def session_user(request: Request) -> str | None:
    """The signed-in admin, or None (no error): for pages that also work without signing in."""
    s = SESSIONS.get(request.cookies.get(COOKIE, ""))
    return s["user"] if s and s["exp"] > time.time() else None


@router.post("/logout")
def logout(request: Request, response: Response, user: str = Depends(current_user)):
    with _LOCK:
        SESSIONS.pop(request.cookies.get(COOKIE, ""), None)
        _save()
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(user: str = Depends(current_user)):
    return {"user": user}
