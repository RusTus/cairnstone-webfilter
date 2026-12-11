"""Box status: services, bridge, fail-open guard, category lists, system."""
import json
import os
import shlex
import subprocess
import time

from fastapi import APIRouter, Depends, HTTPException

from .auth import admin_user, audit, current_user

SYS_NET = os.environ.get("WSA_SYSFS", "/sys/class/net")
GUARD_STATE = os.environ.get("WSA_GUARD_STATE", "/run/wsa/guard.state")
SWITCH_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "guard-switches.jsonl")
FLAP_HOUR = 3   # this many drops to bypass in an hour: the relays are flapping (each switch drops the link)
LISTS_DIR = os.environ.get("WSA_LISTS_DIR", "/var/lib/wsa/lists")
SERVICES = ("wsa-dns", "wsa-blockpage", "wsa-guard", "wsa-web", "wsa-sense", "wsa-identify")

REPORT = shlex.split(os.environ.get("WSA_REPORT_BIN", "/usr/local/sbin/wsa-report"))

router = APIRouter(prefix="/api/status")
_hardware: dict = {}
_list_counts: dict[str, tuple[float, int]] = {}


def _kv(path: str) -> dict[str, str]:
    try:
        with open(path) as f:
            return dict(line.strip().split("=", 1) for line in f if "=" in line)
    except OSError:
        return {}


def services() -> dict[str, str]:
    try:
        r = subprocess.run(["systemctl", "is-active", *SERVICES], capture_output=True, text=True, timeout=5)
        states = r.stdout.split()
    except (OSError, subprocess.SubprocessError):
        states = []
    return {s: (states[i] if i < len(states) else "unknown") for i, s in enumerate(SERVICES)}


def bridge(pair: int = 1) -> dict:
    """The filtering bridge (br0), or with pair=2 the second pair's (br1)."""
    sfx = "2" if pair == 2 else ""
    br = os.path.join(SYS_NET, "br1" if pair == 2 else "br0")
    conf = _kv(os.environ.get("WSA_BRIDGE_CONF", "/etc/wsa/bridge"))
    ports = {k: conf.get(k + sfx) for k in ("wan", "lan", "confirmed")}
    if not os.path.isdir(os.path.join(br, "bridge")):
        return {"up": False, "members": [], "wan": ports.get("wan"), "lan": ports.get("lan"),
                "confirmed": ports.get("confirmed") == "yes"}
    try:
        members = sorted(os.listdir(os.path.join(br, "brif")))
        with open(os.path.join(br, "operstate")) as f:
            state = f.read().strip()
    except OSError:
        members, state = [], "unknown"
    # "up" = set up and switched on (the interface's up flag), as wsa-guard checks it. Not the same as having a link:
    # on relay hardware the bridge ports only get a link once the relays put the box inline.
    try:
        with open(os.path.join(br, "flags")) as f:
            up = bool(int(f.read().strip(), 16) & 0x1)
    except (OSError, ValueError):
        up = state == "up"
    return {"up": up, "link": state == "up", "state": state, "members": members, "wan": ports.get("wan"),
            "lan": ports.get("lan"), "confirmed": ports.get("confirmed") == "yes"}


def lists() -> list[dict]:
    out = []
    try:
        names = sorted(n for n in os.listdir(LISTS_DIR) if n.endswith(".txt"))
    except OSError:
        return out
    for n in names:
        p = os.path.join(LISTS_DIR, n)
        try:
            mtime = os.path.getmtime(p)
        except OSError:
            continue
        cached = _list_counts.get(p)
        if not cached or cached[0] != mtime:
            with open(p, "rb") as f:
                count = sum(1 for line in f if line.strip() and not line.startswith((b"#", b"!")))
            cached = _list_counts[p] = (mtime, count)
        out.append({"category": n[:-4], "domains": cached[1], "updated": int(mtime)})
    return out


def system() -> dict:
    info: dict = {}
    try:
        with open("/proc/uptime") as f:
            info["uptime"] = int(float(f.read().split()[0]))
        info["load"] = os.getloadavg()[0]
        mem = _kv_space("/proc/meminfo")
        total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
        info["mem_total"], info["mem_used"] = total * 1024, (total - avail) * 1024
    except OSError:
        pass
    info["build"] = _kv(os.environ.get("WSA_BUILD", "/etc/wsa/build"))
    info["hardware"] = hardware()
    info["time"] = int(time.time())
    return info


def hardware() -> dict:
    """What hardware this is (wsa-report --hardware; read-only). Asked once: the hardware does not change."""
    if not _hardware:
        try:
            r = subprocess.run([*REPORT, "--hardware"], capture_output=True, text=True, timeout=20)
            _hardware.update(json.loads(r.stdout))
        except (OSError, subprocess.SubprocessError, ValueError):
            return {}
    return dict(_hardware)


MEMINFO = os.environ.get("WSA_MEMINFO", "/proc/meminfo")
DNS_FDS = os.environ.get("WSA_DNS_FDS", "/run/wsa/dns-fds.json")
FILES_HIGH = 80   # per cent of the filter's open-file limit: an alert (it restarts itself at 95)


def files(now: int | None = None) -> dict | None:
    """The filter's open files (sockets included) against its limit, from wsa-dns (every 5 s). None if not known."""
    try:
        with open(DNS_FDS) as f:
            d = json.load(f)
        open_, limit = int(d["open"]), int(d["limit"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if now is None:
        now = int(time.time())
    if limit <= 0 or now - int(d.get("t") or 0) > 60:   # stale: the filter is not running (its own alert)
        return None
    return {"open": open_, "limit": limit, "sockets": int(d.get("sockets") or 0),
            "bridge_conns": int(d.get("bridge_conns") or 0), "proxy_conns": int(d.get("proxy_conns") or 0),
            "pct": round(open_ * 100 / limit, 1), "high": FILES_HIGH}


def memory() -> dict | None:
    """Total and available memory in MB (None if unknown)."""
    try:
        m = _kv_space(MEMINFO)
    except OSError:
        return None
    if not m.get("MemTotal") or "MemAvailable" not in m:
        return None
    return {"total_mb": m["MemTotal"] // 1024, "available_mb": m["MemAvailable"] // 1024}


def _kv_space(path: str) -> dict[str, int]:
    out = {}
    with open(path) as f:
        for line in f:
            k, _, v = line.partition(":")
            try:
                out[k] = int(v.split()[0])
            except (ValueError, IndexError):
                pass
    return out


def switches(now: int | None = None) -> dict:
    """The fail-open guard's relay switches (each one drops the link for a moment): drops to bypass in the last hour,
    day and week, and the newest switches."""
    now = now or int(time.time())
    rows = []
    try:
        with open(SWITCH_LOG, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - (1 << 20)))
            for ln in f.read().split(b"\n"):
                try:
                    e = json.loads(ln)
                except ValueError:
                    continue
                if isinstance(e, dict) and isinstance(e.get("t"), int) and e["t"] >= now - 7 * 86400:
                    rows.append({"t": e["t"], "mode": e.get("mode"), "reason": e.get("reason") or "",
                                 "hold": e.get("hold") or 0})
    except OSError:
        pass
    drops = [e["t"] for e in rows if e["mode"] == "bypass"]
    return {"hour": sum(t >= now - 3600 for t in drops), "day": sum(t >= now - 86400 for t in drops),
            "week": len(drops), "switches": len(rows), "recent": rows[-12:][::-1], "flap_hour": FLAP_HOUR}


@router.get("")
def get_status(user: str = Depends(current_user)):
    sv = services()
    from . import scan
    if scan.enabled():   # (shown here only: the scanner has its own alert, after the first download)
        for u in ("clamav-freshclam", "clamav-daemon"):
            sv[u] = scan._state(u + ".service", "is-active")
    return {"services": sv, "bridge": bridge(), "guard": _kv(GUARD_STATE), "lists": lists(),
            "system": system(), "switches": switches(), "files": files()}


@router.get("/report")
def get_report(private: bool = False, user: str = Depends(admin_user)):
    """The diagnostic report (wsa-report): read-only, with MAC addresses and secrets blanked."""
    try:
        r = subprocess.run([*REPORT, *(["--private"] if private else [])], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise HTTPException(502, f"Could not make the report: {e}")
    if r.returncode or not r.stdout:
        raise HTTPException(502, "Could not make the report: " + (r.stderr.strip()[-300:] or "no output"))
    audit(user, "report", what="diagnostic report")
    return {"text": r.stdout}
