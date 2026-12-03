"""Two-step sign-in with an authenticator app (TOTP, RFC 6238: SHA-1, 6 digits, 30 seconds), standard library only.

Per account, in a root-only file: the secret, whether it is on, the last time step used (a code works once), and
hashes of one-time recovery codes for when the phone is lost.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import tempfile
import threading
import time
import urllib.parse

STEP, DIGITS, WINDOW = 30, 6, 1  # a code from the step before or after also works (clocks drift)
_LOCK = threading.Lock()


def _file() -> str:
    from .auth import STATE_DIR
    return os.path.join(STATE_DIR, "totp.json")


def _load() -> dict:
    try:
        with open(_file()) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(d: dict) -> None:
    path = _file()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".totp-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, path)


def code_at(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** DIGITS).zfill(DIGITS)


def _hash(code: str) -> str:
    return hashlib.sha256(code.replace("-", "").lower().encode()).hexdigest()


def enabled(user: str) -> bool:
    return bool(_load().get(user, {}).get("on"))


def start(user: str, issuer: str) -> dict:
    """A new secret, not on until confirmed with a code from the app."""
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    with _LOCK:
        d = _load()
        e = d.setdefault(user, {})
        e["pending"] = secret
        _save(d)
    label = urllib.parse.quote(f"{issuer}:{user}")
    uri = f"otpauth://totp/{label}?secret={secret}&issuer={urllib.parse.quote(issuer)}&algorithm=SHA1&digits=6&period=30"
    return {"secret": secret, "uri": uri}


def _match(secret: str, code: str, last: int, now: float) -> int | None:
    code = "".join(code.split())
    if not (code.isdigit() and len(code) == DIGITS):
        return None
    cur = int(now // STEP)
    for step in range(cur - WINDOW, cur + WINDOW + 1):
        if step > last and hmac.compare_digest(code_at(secret, step), code):
            return step
    return None


def confirm(user: str, code: str, now: float | None = None) -> list[str] | None:
    """Turns it on if the code fits the pending secret; returns new recovery codes (shown once)."""
    now = now or time.time()
    with _LOCK:
        d = _load()
        e = d.get(user) or {}
        if not e.get("pending"):
            return None
        step = _match(e["pending"], code, 0, now)
        if step is None:
            return None
        recovery = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(8)]
        d[user] = {"secret": e["pending"], "on": True, "last": step, "since": int(now),
                   "recovery": [_hash(c) for c in recovery]}
        _save(d)
    return recovery


def check(user: str, code: str, now: float | None = None) -> bool:
    """A code from the app (each works once) or a recovery code (used up)."""
    now = now or time.time()
    with _LOCK:
        d = _load()
        e = d.get(user)
        if not e or not e.get("on"):
            return False
        step = _match(e["secret"], code, int(e.get("last", 0)), now)
        if step is not None:
            e["last"] = step
            _save(d)
            return True
        h = _hash(code.strip())
        if len(code.strip()) == 9 and h in e.get("recovery", []):
            e["recovery"].remove(h)
            _save(d)
            return True
    return False


def remove(user: str) -> None:
    with _LOCK:
        d = _load()
        if d.pop(user, None) is not None:
            _save(d)


def info(user: str) -> dict:
    e = _load().get(user) or {}
    return {"on": bool(e.get("on")), "since": e.get("since"), "recovery_left": len(e.get("recovery", []))}
