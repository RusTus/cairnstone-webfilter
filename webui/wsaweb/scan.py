"""Virus scanning with ClamAV (dnsfilter/src/scan.rs), off by default.

Turning it on starts ClamAV's own services (freshclam downloads the virus database and keeps it up to date;
clamd, started by wsa-scan.path once the database is in, does the scanning) and writes {"on": true} to
/etc/wsa/scan.json, which tells the filter to hand files to clamd. The filter scans files coming in through plain
HTTP (proxy) and inspected HTTPS, up to a size, never from trusted download sites, and lets files through when
clamd cannot answer (fail-open).
"""
import json
import os
import socket
import subprocess
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .auth import current_user

CONF = os.environ.get("WSA_SCAN_CONF", "/etc/wsa/scan.json")
SOCK = os.environ.get("WSA_CLAMD_SOCKET", "/var/run/clamav/clamd.ctl")
SYSTEMCTL = os.environ.get("WSA_SYSTEMCTL", "systemctl").split()
RELOAD = os.environ.get("WSA_RELOAD", "systemctl reload wsa-dns").split()
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
DAEMON, FRESHCLAM, PATH_UNIT = "clamav-daemon.service", "clamav-freshclam.service", "wsa-scan.path"
START = "wsa-scan-start.service"
DB_DIR = os.environ.get("WSA_CLAMAV_DB", "/var/lib/clamav")
FRESHCLAM_LOG = os.environ.get("WSA_FRESHCLAM_LOG", "/var/log/clamav/freshclam.log")
UNITS = (FRESHCLAM, DAEMON, PATH_UNIT)
NEED_MB = 2048         # clamd holds the whole database in memory (about 1.2 GB, more while it reloads)
MAX_MB = 25            # clamd's own limit for one file (StreamMaxLength)

router = APIRouter(prefix="/api/scan")


def _ctl(*args: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run([*SYSTEMCTL, *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(args, 1, "", str(e))


def _state(unit: str, what: str) -> str:
    return (_ctl(what, unit).stdout.strip().splitlines() or ["unknown"])[0]


def settings() -> dict:
    try:
        with open(CONF) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    return {"on": d.get("on") is True}


def _write(on: bool) -> None:
    tmp = CONF + ".new"
    with open(tmp, "w") as f:
        json.dump({"on": on, "max_mb": MAX_MB}, f)
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, CONF)


def _reload() -> None:
    try:
        subprocess.run(RELOAD, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass


def clamd_version(timeout: float = 2.0) -> dict | None:
    """clamd's VERSION answer ("ClamAV 1.4.3/27480/Tue Dec  2 08:23:45 2026"), or None when it does not answer."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(SOCK)
            s.sendall(b"zVERSION\0")
            data = b""
            while not data.endswith(b"\0") and len(data) < 512:
                chunk = s.recv(512)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return None
    text = data.rstrip(b"\0\n").decode("utf-8", "replace")
    parts = text.split("/")
    if not parts[0].startswith("ClamAV"):
        return None
    out = {"engine": parts[0].removeprefix("ClamAV ").strip(), "database": None, "database_date": None}
    if len(parts) >= 3:
        out["database"] = parts[1].strip()
        try:
            out["database_date"] = int(time.mktime(time.strptime(" ".join(parts[2].split()), "%a %b %d %H:%M:%S %Y")))
        except ValueError:
            pass
    return out


def enabled() -> bool:
    return settings()["on"]


def box_alert(now: int) -> list[dict]:
    """Turned on, but the scanner is not answering (files then pass unscanned). Not while it is still starting:
    the first database download takes a few minutes."""
    if not enabled():
        return []
    if clamd_version(1.0):
        return []
    try:
        since = os.stat(CONF).st_mtime
    except OSError:
        since = 0
    if now - since < 30 * 60:
        return []
    return [{"id": "svc|clamav", "kind": "service", "level": "critical", "service": "Virus scanning",
             "state": _state(DAEMON, "is-active"), "last": now, "box": True}]


def _audit(user: str, what: dict) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": "virus-scanning", **what}) + "\n")
    except OSError:
        pass


def _start() -> None:
    """Start (or start again) everything: freshclam, the watch for the database, and clamd if the database is in."""
    _ctl("reset-failed", PATH_UNIT, DAEMON, FRESHCLAM, START)
    _ctl("enable", "--now", FRESHCLAM, PATH_UNIT)
    _ctl("enable", DAEMON)
    _ctl("start", "--no-block", START)


def database() -> dict:
    """Which parts of the virus database are on disk ({name: {size, t}}); clamd needs main and daily."""
    out = {}
    for name in ("main", "daily", "bytecode"):
        for ext in ("cvd", "cld"):
            try:
                st = os.stat(os.path.join(DB_DIR, f"{name}.{ext}"))
            except OSError:
                continue
            out[name] = {"size": st.st_size, "t": int(st.st_mtime)}
            break
    return out


def freshclam_log(lines: int = 6) -> list[str]:
    """freshclam's last lines (what it downloaded, or why it could not)."""
    try:
        with open(FRESHCLAM_LOG, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 8192))
            tail = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []
    return [x.strip()[:300] for x in tail if x.strip() and not set(x.strip()) <= set("-")][-lines:]


def _status() -> dict:
    from .status import memory
    on = enabled()
    v = clamd_version() if on else None
    mem = memory()
    out = {"enabled": on, "running": bool(v), "version": v, "state": _state(DAEMON, "is-active"),
           "updater": _state(FRESHCLAM, "is-active"), "max_mb": MAX_MB, "need_mb": NEED_MB,
           "memory_mb": mem["total_mb"] if mem else None}
    if on and not v:
        db = database()
        out.update(database_files=db, missing=[n for n in ("main", "daily") if n not in db],
                   watch=_state(PATH_UNIT, "is-active"), log=freshclam_log())
    return out


def recent(events, since: int, limit: int = 20) -> list[dict]:
    """Files the scanner caught (newest first), with the device's name."""
    from .devices import Ident
    rows = [e for e in events if e.t >= since and e.category == "virus" and e.virus]
    rows.reverse()
    ident = Ident()
    return [{"t": e.t, "client": e.client, "name": ident.admin_name(e.client) or ident.auto_name(e.client),
             "site": e.site, "file": e.file, "virus": e.virus, "action": e.action} for e in rows[:limit]]


@router.get("")
def get_scan(user: str = Depends(current_user)):
    from .activity import STORE
    return {**_status(), "recent": recent(STORE.snapshot(), int(time.time()) - 7 * 86400)}


class Settings(BaseModel):
    enabled: bool
    force: bool = False     # turn on even with little memory


@router.put("")
def put_scan(body: Settings, user: str = Depends(current_user)):
    was = enabled()
    if body.enabled:
        from .status import memory
        mem = memory()
        if mem and mem["total_mb"] < NEED_MB and not body.force:
            raise HTTPException(409, f"The virus scanner needs about {NEED_MB // 1024} GB of memory and this box has "
                                     f"{mem['total_mb'] / 1024:.1f} GB. Turn it on anyway?")
        _write(True)
        _start()
    else:
        _write(False)
        _ctl("disable", "--now", *UNITS)
        _ctl("disable", "--now", "clamav-daemon.socket")
    _reload()
    if body.enabled != was:
        _audit(user, {"enabled": body.enabled})
    return get_scan(user)


@router.post("/retry")
def retry(user: str = Depends(current_user)):
    """Turned on but not running: start freshclam, the watch and clamd again (after a failed download, say)."""
    if not enabled():
        raise HTTPException(409, "Virus scanning is off.")
    _start()
    _audit(user, {"retry": True})
    return get_scan(user)
