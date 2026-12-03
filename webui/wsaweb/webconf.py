"""The web interface's own settings (Settings, Web interface): who may open it (networks), and how long a sign-in
lasts. Kept in WEB_CONF (JSON), read again when it changes. Deleting the file from a console opens the web
interface to every address again (the way back after locking yourself out)."""
import ipaddress
import json
import os
import tempfile
import threading

WEB_CONF = os.environ.get("WSA_WEB_CONF", "/etc/wsa/web.json")
DEFAULTS = {"allow": [], "idle_minutes": 60, "session_hours": 8}
IDLE_CHOICES = (0, 15, 30, 60, 120, 240, 480)  # 0: never (only the longest session applies)
SESSION_CHOICES = (1, 2, 4, 8, 12, 24)
_cache: tuple = (None, DEFAULTS, [])
_lock = threading.Lock()


def load() -> dict:
    return _load()[0]


def nets() -> list:
    return _load()[1]


def _load() -> tuple[dict, list]:
    global _cache
    try:
        mt = os.stat(WEB_CONF).st_mtime_ns
    except OSError:
        mt = None
    if _cache[0] == mt:
        return _cache[1], _cache[2]
    d = dict(DEFAULTS)
    if mt is not None:
        try:
            with open(WEB_CONF) as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                d.update({k: raw[k] for k in DEFAULTS if k in raw})
        except (OSError, ValueError):
            pass
    parsed = []
    for n in d.get("allow") or []:
        try:
            parsed.append(ipaddress.ip_network(n, strict=False))
        except (ValueError, TypeError):
            pass
    if d.get("idle_minutes") not in IDLE_CHOICES:
        d["idle_minutes"] = DEFAULTS["idle_minutes"]
    if d.get("session_hours") not in SESSION_CHOICES:
        d["session_hours"] = DEFAULTS["session_hours"]
    with _lock:
        _cache = (mt, d, parsed)
    return d, parsed


def allowed(ip: str) -> bool:
    """May `ip` open the web interface? Everyone when no networks are listed; the box itself always."""
    ns = nets()
    if not ns:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.is_loopback:
        return True
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return any(a in n for n in ns if n.version == a.version)


def save(d: dict) -> None:
    os.makedirs(os.path.dirname(WEB_CONF) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(WEB_CONF) or ".", prefix=".web-")
    with os.fdopen(fd, "w") as f:
        json.dump({k: d[k] for k in DEFAULTS}, f, indent=1)
    os.chmod(tmp, 0o644)
    os.replace(tmp, WEB_CONF)
