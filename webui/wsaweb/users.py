"""Users: who is signed in at each device, from the domain controllers' logon events.

A small PowerShell script on each domain controller (logon_reporter.ps1, downloaded from the Users page with
this box's address, a token and the box's certificate fingerprint filled in) reads the DC's own Security log
(4624 logon, 4768 Kerberos ticket) and POSTs "user X signed in at address Y" to /api/logons. Nothing is
installed on the PCs and no domain password is stored on the box.

The newest logon at an address wins; a binding older than USER_TTL is shown as earlier, not current.
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from .auth import STATE_DIR, current_user

USERS_FILE = os.path.join(STATE_DIR, "users.json")
CERT = os.environ.get("WSA_WEB_CERT", "/etc/wsa/blockpage.pem")
SCRIPT = os.path.join(os.path.dirname(__file__), "logon_reporter.ps1")
# address -> policy group, for devices whose signed-in user is in a group's AD groups (read by the filter)
ASSIGN_FILE = os.environ.get("WSA_ASSIGN_FILE", os.path.join(STATE_DIR, "assign.json"))
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
USER_TTL = 12 * 3600
# accounts that are never a person at a device
SKIP = re.compile(r"^(anonymous logon|system|local service|network service|dwm-\d+|umfd-\d+|.*\$)$", re.I)

router = APIRouter(prefix="/api/users")
logons = APIRouter()
_LOCK = threading.Lock()
_state: dict = {}


def _load() -> dict:
    if _state:
        return _state
    try:
        with open(USERS_FILE) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    d.setdefault("bindings", {})
    d.setdefault("dcs", {})
    d.setdefault("ignore", [])
    if not isinstance(d.get("token"), str) or len(d["token"]) < 20:
        d["token"] = secrets.token_urlsafe(32)
    _state.update(d)
    return _state


def _save() -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".users-")
    with os.fdopen(fd, "w") as f:  # 0600: holds the token
        json.dump(_state, f, indent=0)
    os.replace(tmp, USERS_FILE)


def bindings() -> dict[str, dict]:
    """address -> {user, domain, t, how, dc} (newest logon)."""
    with _LOCK:
        return dict(_load()["bindings"])


def _policy_groups() -> list[tuple[str, set[str]]]:
    """(policy group, its AD groups lower-cased) in file order, for groups that have AD groups."""
    import tomllib
    from .policy import FILTER
    try:
        with open(FILTER, "rb") as f:
            cfg = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError):
        return []
    return [(g["name"], {x.lower() for x in g.get("ad_groups", [])}) for g in cfg.get("group", []) if g.get("ad_groups")]


def assignments(binds: dict, now: int | None = None) -> dict[str, str]:
    """Address -> policy group: the first policy group (in order) with one of the signed-in user's AD groups."""
    now = now or int(time.time())
    pg = _policy_groups()
    out = {}
    if not pg:
        return out
    for ip, b in binds.items():
        if now - b["t"] > USER_TTL or not b.get("groups"):
            continue
        mine = {g.lower() for g in b["groups"]}
        for name, ad in pg:
            if mine & ad:
                out[ip] = name
                break
    return out


def write_assign() -> None:
    """Rewrite the filter's assignment file when it changes."""
    with _LOCK:
        a = assignments(dict(_load()["bindings"]))
    text = json.dumps(a, sort_keys=True)
    try:
        with open(ASSIGN_FILE) as f:
            if f.read() == text:
                return
    except OSError:
        pass
    try:
        d = os.path.dirname(os.path.abspath(ASSIGN_FILE))
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".assign-")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, ASSIGN_FILE)
    except OSError:
        pass


def user_at(b: dict | None, now: int | None = None) -> str | None:
    """'DOMAIN\\user' when the binding is current, else None."""
    if not b or (now or time.time()) - b["t"] > USER_TTL:
        return None
    return f"{b['domain']}\\{b['user']}" if b.get("domain") else b["user"]


def _audit(user: str, **what) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, **what}) + "\n")
    except OSError:
        pass


# ---- from the domain controllers ----
class Logon(BaseModel):
    t: int
    user: str = Field(max_length=128)
    domain: str = Field("", max_length=128)
    ip: str = Field(max_length=64)
    how: str = Field("", max_length=24)
    # the user's Active Directory groups (nested ones too), from newer reporter scripts
    groups: list[str] | None = Field(None, max_length=1000)


class Report(BaseModel):
    dc: str = Field(max_length=64)
    events: list[Logon] = Field(default_factory=list, max_length=1000)


@logons.post("/api/logons")
def report(body: Report, request: Request):
    auth = request.headers.get("authorization", "")
    with _LOCK:
        d = _load()
        if not auth.startswith("Bearer ") or not secrets.compare_digest(auth[7:].encode(), d["token"].encode()):
            raise HTTPException(401, "Wrong token.")
        now = int(time.time())
        ignore = {x.lower() for x in d["ignore"]}
        used = 0
        for e in body.events:
            user = " ".join(e.user.split())
            if not user or SKIP.match(user) or user.lower() in ignore or e.t > now + 300:
                continue
            try:
                ip = str(ipaddress.ip_address(e.ip.strip().removeprefix("::ffff:")))
            except ValueError:
                continue
            if ipaddress.ip_address(ip).is_loopback:
                continue
            old = d["bindings"].get(ip)
            if old and old["t"] > e.t:
                continue
            new = {"user": user, "domain": " ".join(e.domain.split()).upper(), "t": e.t, "how": e.how, "dc": body.dc}
            if e.groups is not None:
                new["groups"] = sorted({" ".join(g.split())[:256] for g in e.groups if g.strip()}, key=str.lower)[:300]
            elif old and old["user"].lower() == user.lower() and old.get("groups"):
                new["groups"] = old["groups"]
            # (Kerberos events name the domain as CORP.EXAMPLE, logon events as CORP: compare the user only)
            if old and old["user"].lower() != user.lower():
                new["before"] = {k: old[k] for k in ("user", "domain", "t")}
            elif old and old.get("before"):
                new["before"] = old["before"]
            d["bindings"][ip] = new
            used += 1
        dc = d["dcs"].setdefault(body.dc, {"first": now, "events": 0})
        dc["last"] = now
        dc["events"] += used
        dc["address"] = request.client.host if request.client else None
        if len(d["bindings"]) > 20000:  # keep the newest
            d["bindings"] = dict(sorted(d["bindings"].items(), key=lambda kv: -kv[1]["t"])[:20000])
        _save()
    write_assign()
    return {"ok": True, "used": used}


# ---- the Users page ----
@router.get("")
def get_users(user: str = Depends(current_user)):
    from .devices import Ident  # (devices imports this module)
    ident = Ident()
    now = int(time.time())
    with _LOCK:
        d = _load()
        rows = [{"ip": ip, **b, "current": now - b["t"] <= USER_TTL} for ip, b in d["bindings"].items()]
        dcs = [{"name": k, **v, "ok": now - v.get("last", 0) < 180} for k, v in sorted(d["dcs"].items())]
        ignore = list(d["ignore"])
    assigned = assignments({r["ip"]: r for r in rows}, now)
    for r in rows:
        r["device"] = ident.admin_name(r["ip"]) or ident.auto_name(r["ip"])
        r["policy"] = assigned.get(r["ip"])
    rows.sort(key=lambda r: -r["t"])
    return {"users": rows, "dcs": dcs, "ignore": ignore, "ttl": USER_TTL}


def cert_pin() -> str | None:
    try:
        with open(CERT) as f:
            pem = f.read()
    except OSError:
        return None
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem, re.S)
    if not m:
        return None
    return hashlib.sha256(base64.b64decode("".join(m[1].split()))).hexdigest().upper()


def _box(request: Request) -> str:
    host = request.headers.get("host") or f"{request.url.hostname}:{request.url.port or 443}"
    if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}(:\d{1,5})?|\[[0-9A-Fa-f:.]{2,45}\](:\d{1,5})?", host):
        raise HTTPException(400, "Open the web interface by the box's name or address to get the script.")
    return f"https://{host}"


@router.get("/setup")
def setup(request: Request, user: str = Depends(current_user)):
    with _LOCK:
        d = _load()
        if not os.path.exists(USERS_FILE):
            _save()
        token = d["token"]
    return {"token": token, "pin": cert_pin(), "box": _box(request)}


@router.get("/script")
def script(request: Request, user: str = Depends(current_user)):
    pin = cert_pin()
    if not pin:
        raise HTTPException(500, f"Cannot read this box's certificate ({CERT}).")
    with _LOCK:
        token = _load()["token"]
    with open(SCRIPT, encoding="utf-8") as f:
        text = f.read()
    text = text.replace("@BOX@", _box(request)).replace("@TOKEN@", token).replace("@PIN@", pin)
    _audit(user, what="logon-reporter-download")
    # Windows PowerShell 5.1 reads a script without a BOM as the local code page; keep it ASCII with CRLF
    body = text.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii", "replace")
    return Response(body, media_type="application/octet-stream",
                    headers={"Content-Disposition": 'attachment; filename="webfilter-logons.ps1"'})


@router.post("/token")
def new_token(user: str = Depends(current_user)):
    with _LOCK:
        d = _load()
        d["token"] = secrets.token_urlsafe(32)
        _save()
    _audit(user, what="logon-reporter-token")
    return {"ok": True}


class Ignore(BaseModel):
    ignore: list[str] = Field(max_length=500)


@router.put("/ignore")
def set_ignore(body: Ignore, user: str = Depends(current_user)):
    names = sorted({" ".join(x.split()) for x in body.ignore if x.strip()}, key=str.lower)
    if any(len(x) > 128 for x in names):
        raise HTTPException(422, "A name is too long.")
    with _LOCK:
        d = _load()
        d["ignore"] = names
        low = {x.lower() for x in names}
        d["bindings"] = {ip: b for ip, b in d["bindings"].items() if b["user"].lower() not in low}
        _save()
    write_assign()
    _audit(user, what="logon-ignore", ignore=names)
    return {"ignore": names}


@router.delete("/dcs/{name}")
def forget_dc(name: str, user: str = Depends(current_user)):
    with _LOCK:
        d = _load()
        if d["dcs"].pop(name, None) is None:
            raise HTTPException(404, "Unknown domain controller.")
        _save()
    return {"ok": True}
