"""VPN users by name: who had which VPN tunnel address, and when, from the firewall's syslog.

Remote users on the firewall's SSL-VPN get addresses from a pool, and their traffic reaches the bridge from the
firewall, so every tunnel address carries the firewall's hardware address and would be named after it. This listens
for the firewall's own SSL-VPN tunnel-up / tunnel-down events (FortiGate syslog: logid 0101039947 / 0101039948,
fields user, tunnelip, remip), keeps (user, address, from, to) with times, and names pool addresses by the person
who had them at the time of each event ("VPN: pat"), or "VPN user" when nobody is known.

Read-only toward the firewall: it only receives what the firewall is set to send. Nothing is put in the VPN or DNS
path. The listener binds to the management address only and keeps packets only from the firewall addresses listed.
"""
import ipaddress
import json
import os
import re
import socket
import sqlite3
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, current_user

CONF = os.path.join(STATE_DIR, "vpn.json")
DB = os.path.join(STATE_DIR, "vpn.db")
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
PORT = 5514
KEEP_DAYS = 90
OPEN_MAX = 24 * 3600      # a tunnel with no tunnel-down event is taken to have ended after this long
MAX_ROWS = 200_000
UP_IDS = {"0101039947"}
DOWN_IDS = {"0101039948"}

router = APIRouter(prefix="/api/vpnusers")
_vpn_cache: dict[str, bool] = {}   # is_vpn answers (it runs for every event)
_LOCK = threading.RLock()
_state = {"conf": None, "conf_mtime": None, "pools": [], "index": None, "bound": None, "error": None,
          "last": 0, "events": 0, "ignored": {}, "unknown": {}}


# ---- settings ----
def _ip(s: str) -> str:
    return str(ipaddress.ip_address(s.strip()))


def parse_pool(s: str) -> tuple[int, int]:
    """'192.0.2.100-192.0.2.200' or '192.0.2.0/24' -> (first, last) as numbers. ValueError if neither."""
    s = s.strip()
    if "-" in s:
        a, b = (ipaddress.ip_address(x.strip()) for x in s.split("-", 1))
        if a.version != b.version or int(a) > int(b):
            raise ValueError(s)
        return int(a), int(b)
    n = ipaddress.ip_network(s, strict=False)
    return int(n.network_address), int(n.broadcast_address)


def conf() -> dict:
    now = time.monotonic()
    if _state["conf"] is not None and now - _state.get("checked", 0) < 5:
        return _state["conf"]
    try:
        m = os.stat(CONF).st_mtime_ns
    except OSError:
        m = None
    with _LOCK:
        _state["checked"] = now
        if _state["conf"] is None or m != _state["conf_mtime"]:
            d = {"pools": [], "senders": [], "port": PORT}
            try:
                with open(CONF) as f:
                    x = json.load(f)
                if isinstance(x, dict):
                    d["pools"] = [p for p in x.get("pools", []) if isinstance(p, str)]
                    d["senders"] = [s for s in x.get("senders", []) if isinstance(s, str)]
                    if isinstance(x.get("port"), int) and 1024 <= x["port"] <= 65535:
                        d["port"] = x["port"]
            except (OSError, ValueError):
                pass
            pools = []
            for p in d["pools"]:
                try:
                    pools.append(parse_pool(p))
                except ValueError:
                    pass
            _state.update(conf=d, conf_mtime=m, pools=pools)
            _vpn_cache.clear()
        return _state["conf"]


def in_pool(ip: str) -> bool:
    if not ip:
        return False
    pools = (conf(), _state["pools"])[1]
    if not pools:
        return False
    try:
        n = int(ipaddress.ip_address(ip))
    except ValueError:
        return False
    return any(a <= n <= b for a, b in pools)


# ---- history: (user, ip, start, end) ----
def _db() -> sqlite3.Connection:
    os.makedirs(STATE_DIR, exist_ok=True)
    db = sqlite3.connect(DB, timeout=10)
    db.execute("CREATE TABLE IF NOT EXISTS s (user TEXT NOT NULL, ip TEXT NOT NULL, start INTEGER NOT NULL, "
               "end INTEGER, remip TEXT)")
    db.execute("CREATE INDEX IF NOT EXISTS s_ip ON s (ip, start)")
    return db


def _index() -> dict:
    """ip -> [[start, end or None, user], ...] oldest first (the last KEEP_DAYS days), kept in memory."""
    with _LOCK:
        if _state["index"] is None:
            idx: dict = {}
            try:
                db = _db()
                try:
                    for user, ip, start, end in db.execute(
                            "SELECT user, ip, start, end FROM s WHERE start >= ? ORDER BY start",
                            (int(time.time()) - KEEP_DAYS * 86400,)):
                        idx.setdefault(ip, []).append([start, end, user])
                finally:
                    db.close()
            except sqlite3.Error:
                pass
            _state["index"] = idx
        return _state["index"]


def reset() -> None:
    with _LOCK:
        _state["index"] = None
        _state["conf"] = None
        _vpn_cache.clear()


def _end_of(row) -> int:
    return row[1] if row[1] is not None else row[0] + OPEN_MAX


def user_at(ip: str, t: float | None = None) -> str | None:
    """The VPN user who had this address at time t (now if None), else None."""
    rows = _index().get(ip)
    if not rows:
        return None
    t = time.time() if t is None else t
    for row in reversed(rows):
        if row[0] - 5 <= t <= _end_of(row) + 60:
            return row[2]
        if row[0] < t - OPEN_MAX:
            break
    return None


def users_in(ip: str, start: float, end: float) -> set[str]:
    """Everyone who had this address at some point between start and end."""
    out = set()
    for row in _index().get(ip) or ():
        if row[0] - 5 <= end and _end_of(row) + 60 >= start:
            out.add(row[2])
    return out


def is_vpn(ip: str) -> bool:
    """A VPN tunnel address: in a pool, or seen in a tunnel event."""
    if not ip:
        return False
    conf()
    r = _vpn_cache.get(ip)
    if r is None:
        r = in_pool(ip) or ip in _index()
        if len(_vpn_cache) > 100_000:
            _vpn_cache.clear()
        _vpn_cache[ip] = r
    return r


def label(ip: str, t: float | None = None) -> str:
    u = user_at(ip, t)
    return f"VPN: {u}" if u else "VPN user"


def subject(ip: str, t: float) -> str:
    """What a per-device baseline is kept for: the VPN user on a tunnel address (so a recycled address is not
    judged on someone else's history), else the address."""
    if is_vpn(ip):
        u = user_at(ip, t)
        if u:
            return "vpn:" + u
    return ip


def note(action: str, user: str, ip: str, t: int, remip: str | None = None) -> None:
    """Record a tunnel-up ("up") or tunnel-down ("down")."""
    idx = _index()
    with _LOCK:
        db = _db()
        try:
            rows = idx.setdefault(ip, [])
            _vpn_cache[ip] = True
            if action == "up":
                for row in rows:    # this address is someone else's now: close whatever was open on it
                    if row[1] is None and row[0] <= t:
                        row[1] = t
                db.execute("UPDATE s SET end = ? WHERE ip = ? AND end IS NULL AND start <= ?", (t, ip, t))
                db.execute("INSERT INTO s (user, ip, start, end, remip) VALUES (?, ?, ?, NULL, ?)", (user, ip, t, remip))
                rows.append([t, None, user])
                rows.sort(key=lambda r: r[0])
            else:
                open_ = [r for r in rows if r[1] is None and r[2] == user]
                if open_:
                    open_[-1][1] = t
                    db.execute("UPDATE s SET end = ? WHERE rowid = (SELECT rowid FROM s WHERE ip = ? AND user = ? "
                               "AND end IS NULL ORDER BY start DESC LIMIT 1)", (t, ip, user))
                else:   # the box was not listening when it came up: keep what we know (it ended now)
                    db.execute("INSERT INTO s (user, ip, start, end, remip) VALUES (?, ?, ?, ?, ?)",
                               (user, ip, t, t, remip))
                    rows.append([t, t, user])
                    rows.sort(key=lambda r: r[0])
            db.commit()
        finally:
            db.close()


def prune(now: int | None = None) -> None:
    now = int(now or time.time())
    with _LOCK:
        db = _db()
        try:
            db.execute("DELETE FROM s WHERE start < ?", (now - KEEP_DAYS * 86400,))
            n = db.execute("SELECT COUNT(*) FROM s").fetchone()[0]
            if n > MAX_ROWS:
                db.execute("DELETE FROM s WHERE rowid IN (SELECT rowid FROM s ORDER BY start LIMIT ?)", (n - MAX_ROWS,))
            db.commit()
        finally:
            db.close()
        _state["index"] = None
        _vpn_cache.clear()


# ---- the firewall's syslog ----
_KV = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|[^\s"]+)')


def parse(line: str) -> dict | None:
    """A FortiGate SSL-VPN tunnel event -> {"action": "up"/"down", "user", "ip", "remip", "t" (or None)}, else None."""
    kv = {}
    for k, v in _KV.findall(line):
        kv[k] = v[1:-1].replace('\\"', '"') if v.startswith('"') else v
    logid, action = kv.get("logid", ""), kv.get("action", "")
    if logid in UP_IDS or action == "tunnel-up":
        what = "up"
    elif logid in DOWN_IDS or action == "tunnel-down":
        what = "down"
    else:
        return None
    if kv.get("tunneltype") and kv["tunneltype"] != "ssl-tunnel":
        return None     # web mode has no tunnel address
    user = (kv.get("user") or "").strip()
    try:
        ip = _ip(kv.get("tunnelip") or "")
    except ValueError:
        return None
    if not user or user in ("N/A", "(null)") or len(user) > 128:
        return None
    remip = kv.get("remip")
    t = None
    et = kv.get("eventtime", "")
    if et.isdigit():
        n = int(et)
        for div in (1, 1000, 1_000_000, 1_000_000_000):
            if 1e9 <= n / div < 1e10:
                t = int(n / div)
                break
    return {"action": what, "user": user, "ip": ip, "remip": remip if remip and len(remip) <= 64 else None, "t": t}


def take(data: bytes, sender: str, now: float | None = None) -> bool:
    """One syslog packet from `sender`: recorded if it is a tunnel event from a listed firewall address."""
    now = int(now or time.time())
    senders = set(conf()["senders"])
    if sender not in senders:
        with _LOCK:
            u = _state["unknown"]
            if sender in u or len(u) < 20:
                u[sender] = [u.get(sender, [0])[0] + 1, now]
        return False
    ev = parse(data[:8192].decode("utf-8", "replace"))
    if not ev:
        with _LOCK:
            _state["ignored"][sender] = _state["ignored"].get(sender, 0) + 1
        return False
    t = ev["t"] if ev["t"] and abs(ev["t"] - now) <= 600 else now
    note(ev["action"], ev["user"], ev["ip"], t, ev["remip"])
    with _LOCK:
        _state["last"], _state["events"] = now, _state["events"] + 1
    return True


def bind_address() -> str | None:
    """The management address (the listener is never on the bridge)."""
    if os.environ.get("WSA_VPN_BIND") is not None:
        return os.environ["WSA_VPN_BIND"] or None
    from .connection import _address
    return _address()


def _loop() -> None:
    sock, at, last_prune = None, None, 0
    while True:
        c = conf()
        want = (bind_address(), c["port"]) if c["senders"] else None
        if want != at:
            if sock:
                sock.close()
                sock = None
            _state["bound"] = None
            at = want
            if want and want[0]:
                try:
                    fam = socket.AF_INET6 if ":" in want[0] else socket.AF_INET
                    sock = socket.socket(fam, socket.SOCK_DGRAM)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind(want)
                    sock.settimeout(5)
                    _state["bound"], _state["error"] = list(want), None
                except OSError as e:
                    sock = None
                    _state["error"] = f"Cannot listen on {want[0]} port {want[1]}: {e.strerror}"
            elif want:
                _state["error"] = "The management address is not known yet."
            else:
                _state["error"] = None
        if not sock:
            time.sleep(5)
            continue
        end = time.time() + 30
        while time.time() < end:
            try:
                data, addr = sock.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                take(data, addr[0])
            except Exception as e:  # noqa: BLE001 (one bad packet must not stop the listener)
                print(f"wsa-web: VPN syslog: {e!r}", flush=True)
        if time.time() - last_prune > 3600:
            last_prune = time.time()
            try:
                prune()
            except sqlite3.Error:
                pass


def start() -> None:
    if os.environ.get("WSA_VPN_LISTEN", "1") != "0":
        threading.Thread(target=_loop, daemon=True, name="vpn-syslog").start()


# ---- API ----
def _suggest(pools) -> str | None:
    """The smallest range covering the tunnel addresses seen that no pool covers yet."""
    ips = []
    for ip in _index():
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.version == 4 and not in_pool(ip):
            ips.append(a)
    if not ips:
        return None
    lo, hi = min(ips), max(ips)
    return str(lo) if lo == hi else f"{lo}-{hi}"


def status() -> dict:
    c = conf()
    now = int(time.time())
    idx = _index()
    recent = []
    for ip, rows in idx.items():
        for r in rows[-20:]:
            if _end_of(r) >= now - 7 * 86400:
                recent.append({"user": r[2], "ip": ip, "from": r[0], "to": r[1],
                               "open": r[1] is None and r[0] + OPEN_MAX > now})
    recent.sort(key=lambda r: -r["from"])
    return {**c, "listen": _state["bound"], "address": bind_address(), "error": _state["error"],
            "last": _state["last"], "events": _state["events"],
            "unknown": [{"ip": k, "count": v[0], "last": v[1]} for k, v in sorted(_state["unknown"].items(),
                                                                                  key=lambda x: -x[1][1])][:5],
            "suggest": _suggest(c["pools"]), "sessions": recent[:50]}


class Settings(BaseModel):
    pools: list[str] = Field(default_factory=list, max_length=50)
    senders: list[str] = Field(default_factory=list, max_length=10)
    port: int = Field(PORT, ge=1024, le=65535)


@router.get("")
def get_status(user: str = Depends(current_user)):
    return status()


@router.put("")
def put_settings(body: Settings, user: str = Depends(admin_user)):
    pools, senders = [], []
    for p in body.pools:
        p = p.strip()
        if not p:
            continue
        try:
            parse_pool(p)
        except ValueError:
            raise HTTPException(422, f"Not an address range: {p} (use 192.0.2.100-192.0.2.200 or 192.0.2.0/24).")
        pools.append(p)
    for s in body.senders:
        if not s.strip():
            continue
        try:
            senders.append(_ip(s))
        except ValueError:
            raise HTTPException(422, f"Not an address: {s}")
    d = {"pools": pools, "senders": senders, "port": body.port}
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".vpn-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, CONF)
    with _LOCK:
        _state["conf"] = None
        _state["unknown"] = {}
        _vpn_cache.clear()
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "what": "vpn-users", **d}) + "\n")
    except OSError:
        pass
    return status()
