"""Intrusion detection: Suricata watching a copy of the LAN port's traffic (wsa-ids.service), off by default.

The web UI turns it on and off, sets the home network, starts rule downloads (suricata-update, Emerging Threats
Open by default; wsa-ids-update.service/.timer) and reads alerts from Suricata's eve.json. Alerts are matched to
devices and signed-in users, and serious ones go to the wall screen.
"""
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
from collections import Counter, deque
from types import SimpleNamespace
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, current_user

CONF = os.environ.get("WSA_IDS_CONF", "/etc/wsa/ids.conf")
EVE = os.environ.get("WSA_IDS_EVE", "/var/log/wsa/ids/eve.json")
STATS = os.environ.get("WSA_IDS_STATS", os.path.join(os.path.dirname(EVE), "stats.json"))
DROP_WARN = 5.0         # % of packets missed in the last hour that raises a wall warning
DROP_MIN_PACKETS = 10000
RULES = os.environ.get("WSA_IDS_RULES", "/var/lib/suricata/rules/suricata.rules")
SYSTEMCTL = os.environ.get("WSA_SYSTEMCTL", "systemctl").split()
BRIDGE = os.environ.get("WSA_BRIDGE_CONF", "/etc/wsa/bridge")
CAPTURE = os.environ.get("WSA_CAPTURE_CONF", os.environ.get("WSA_ROOT", "") + "/etc/wsa/capture.env")
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
SERVICE, UPDATE, TIMER = "wsa-ids.service", "wsa-ids-update.service", "wsa-ids-update.timer"
DEFAULT_HOME = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
KEEP = 7 * 86400
FIRST_READ = 32 << 20
# Rules that describe ordinary activity rather than an attack: listed, but never raised on the wall screen.
QUIET = re.compile(r"^(ET INFO|ET POLICY|ET HUNTING|ET GAMES|ET CHAT|ET USER_AGENTS|SURICATA )")

SILENCE = os.path.join(STATE_DIR, "ids-silence.json")
# Suricata's connection records (eve "flow", one per connection when it ends) go to a file in a 32 MB memory-only
# mount (run-wsaflows.mount), never disk. Suricata never waits for us: when the area is full it drops records.
# What has been read is given back to the mount (a hole punched in the file: Suricata carries on writing at the
# end, nothing it wrote is lost), at most every FLOW_FREE_EVERY bytes read.
FLOW_FILE = os.environ.get("WSA_IDS_FLOW_FILE", "/run/wsaflows/flow.json")
FLOW_FREE_EVERY = int(os.environ.get("WSA_IDS_FLOW_FREE_EVERY", str(1 << 20)))
# where punching holes is not possible: emptied once past this size, and only when all of it has been read
FLOW_EMPTY_AT = int(os.environ.get("WSA_IDS_FLOW_EMPTY_AT", str(8 << 20)))
LINKS_SAVE_EVERY = 5.0   # seconds: the evidence file is written at most this often (not once per connection)
FLOW_MISS_WARN = 5.0   # % of connection records missed in the last hour that raises a wall warning
FLOW_MISS_MIN = 200    # ... once at least this many connections ended
LINKS = os.path.join(STATE_DIR, "ids-links.json")
LINK_KEEP = 3600   # a listed address that really connected within this long of its alert escalates the alert
router = APIRouter(prefix="/api/ids")
_LOCK = threading.Lock()


# ---- silenced rules: known false positives (a SIP trunk tripping a router exploit rule). Still listed on the
# Intrusions page, marked; never raised as an alert. [{sid, device (None: everywhere), sig, user, t}], or a whole
# reputation-list family on one device: [{family, device, user, t}] ----
_FAMILY = re.compile(r"^(ET \S.{2,250}?\S)\s+group\s+\d+$")


def family(sig: str) -> str | None:
    """A reputation-list rule's name without its group number ("ET CINS ... Poor Reputation IP group 182" ->
    "ET CINS ... Poor Reputation IP"); None for any other rule. Inbound and Outbound stay separate families."""
    m = _FAMILY.match((sig or "").strip())
    return m.group(1) if m else None


# IP-reputation lists only (an address is on a list; nothing about what it sent): every group of these can be silenced
# on one device at once. A fixed list, so a new kind of rule is never swallowed. Never scan, exploit, malware, command
# server (ET CNC, Feodo: contact means malware) or Tor rules.
REPUTATION = ("ET CINS Active Threat Intelligence Poor Reputation IP", "ET DROP Dshield Block Listed Source",
              "ET DROP Spamhaus DROP Listed Traffic Inbound", "ET COMPROMISED Known Compromised or Hostile Host Traffic",
              "ET 3CORESec Poor Reputation IP")


def reputation(sig: str) -> bool:
    """An IP-reputation list rule ("... group N" of one of REPUTATION, TCP/UDP variants included)."""
    f = family(sig)
    return bool(f) and any(f == r or f.startswith(r + " ") for r in REPUTATION)


def _entry_ok(x) -> bool:
    if not isinstance(x, dict):
        return False
    if x.get("reputation") is True:
        return isinstance(x.get("device"), str)
    if isinstance(x.get("family"), str):
        return isinstance(x.get("device"), str)
    return isinstance(x.get("sid"), int)


def silenced() -> list[dict]:
    try:
        with open(SILENCE) as f:
            d = json.load(f)
        return [x for x in d if _entry_ok(x)] if isinstance(d, list) else []
    except (OSError, ValueError):
        return []


def _save_silenced(lst: list[dict]) -> None:
    import tempfile
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".ids-silence-")
    with os.fdopen(fd, "w") as f:
        json.dump(lst, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, SILENCE)


def _key(x: dict) -> tuple:
    if x.get("reputation"):
        return ("r", x["device"])
    return ("f", x["family"], x.get("device")) if x.get("family") else ("s", x.get("sid"), x.get("device"))


def escalation(a: dict, dev: str, entry: dict) -> str | None:
    """Why a hit of a silenced reputation rule still goes to the wall, or None (stays quiet): more severe than when it
    was silenced, the device opened the connection, or the listed address really connected."""
    from .scanners import originator
    if int(a.get("sev", 3)) < int(entry.get("sev") or 2):
        return "more severe than when silenced"
    start, _ = originator(a)
    if start == dev:
        return "this device opened the connection"
    if start:
        why = FLOWS.connected(start, dev, a["t"])
        if why:
            return why
    return None


def silencer(lst: list[dict] | None = None):
    """A function (sid, device, sig) -> silenced?"""
    lst = silenced() if lst is None else lst
    pairs = {(x["sid"], x.get("device")) for x in lst if not x.get("family") and not x.get("reputation")}
    fams = {(x["family"], x["device"]) for x in lst if x.get("family")}
    reps = {x["device"]: x for x in lst if x.get("reputation")}

    from . import vpnusers

    def _devs(dev, t):
        devs = [dev]
        if dev and t is not None and vpnusers.is_vpn(dev):   # a VPN tunnel address: silences follow the person
            devs.append(vpnusers.subject(dev, t))
        return devs

    def quiet(sid, dev, sig="", t=None, a=None):
        """a: the alert itself, so the reputation silence's guards can let it through (see escalation)."""
        if (sid, None) in pairs:
            return True
        devs = _devs(dev, t)
        if any((sid, d) in pairs for d in devs):
            return True
        if fams and dev:
            f = family(sig)
            if f and any((f, d) in fams for d in devs):
                return True
        if reps and dev and reputation(sig):
            for d in devs:
                if d in reps and (a is None or not escalation(a, dev, reps[d])):
                    return True
        return False

    def escalated(a, dev):
        """Why a reputation-silenced hit on this device still goes to the wall (None: it is quiet, or not covered)."""
        if not reps or not dev or not reputation(a["sig"]):
            return None
        for d in _devs(dev, a["t"]):
            if d in reps:
                return escalation(a, dev, reps[d])
        return None
    quiet.escalated = escalated
    return quiet


def _ctl(*args: str) -> subprocess.CompletedProcess:
    try:
        return subprocess.run([*SYSTEMCTL, *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(args, 1, "", str(e))


def _state(unit: str, what: str) -> str:
    return (_ctl(what, unit).stdout.strip().splitlines() or ["unknown"])[0]


def _read_conf() -> dict:
    out = {"home": DEFAULT_HOME}
    try:
        with open(CONF) as f:
            for line in f:
                m = re.match(r'^HOME_NET="?\[([^\]]*)\]"?\s*$', line.strip())
                if m:
                    out["home"] = [x for x in m[1].split(",") if x]
    except OSError:
        pass
    return out


def _write_conf(home: list[str]) -> None:
    tmp = CONF + ".new"
    with open(tmp, "w") as f:
        f.write("# Intrusion detection settings (Intrusions page of the web UI).\n")
        f.write(f'HOME_NET="[{",".join(home)}]"\n')
    os.chmod(tmp, 0o644)
    os.replace(tmp, CONF)


def _lan() -> str | None:
    """The port to watch: from Settings, Network (watch only / gateway), else the bridge's LAN port."""
    for path in (CAPTURE, BRIDGE):
        try:
            with open(path) as f:
                m = re.search(r"^lan=(\S+)", f.read(), re.M)
                if m:
                    return m[1]
        except OSError:
            pass
    return None


_rules_cache: tuple = (None, 0)


def _rules() -> dict:
    global _rules_cache
    try:
        st = os.stat(RULES)
    except OSError:
        return {"count": 0, "updated": None}
    key = (st.st_mtime, st.st_size)
    if _rules_cache[0] != key:
        n = 0
        with open(RULES, "rb") as f:
            for line in f:
                if line[:5] in (b"alert", b"drop ", b"rejec", b"pass "):
                    n += 1
        _rules_cache = (key, n)
    return {"count": _rules_cache[1], "updated": int(st.st_mtime)}


def _audit(user: str, what: dict) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": "ids", **what}) + "\n")
    except OSError:
        pass


# ---- alerts from eve.json ----
class _Alerts:
    def __init__(self):
        self.inode, self.pos, self.rest = None, 0, b""
        self.items: deque = deque(maxlen=50000)

    def refresh(self) -> list[dict]:
        with _LOCK:
            try:
                st = os.stat(EVE)
            except OSError:
                return list(self.items)
            if st.st_ino != self.inode or st.st_size < self.pos:
                first = self.inode is None
                self.inode, self.rest = st.st_ino, b""
                self.pos = max(0, st.st_size - FIRST_READ) if first else 0
                if first:   # (a restart soon after the nightly rotation: the last day too)
                    from .activity import rotated_tail
                    self.rest = rotated_tail(EVE, FIRST_READ - st.st_size)
            if st.st_size > self.pos or self.rest.endswith(b"\n"):
                with open(EVE, "rb") as f:
                    f.seek(self.pos)
                    data = self.rest + f.read(st.st_size - self.pos)
                self.pos = st.st_size
                lines = data.split(b"\n")
                self.rest = lines.pop()
                for raw in lines:
                    a = _parse(raw)
                    if a:
                        self.items.append(a)
            cut = time.time() - KEEP
            while self.items and self.items[0]["t"] < cut:
                self.items.popleft()
            return list(self.items)


def _parse(raw: bytes) -> dict | None:
    if b'"alert"' not in raw:
        return None
    try:
        e = json.loads(raw)
        if e.get("event_type") != "alert":
            return None
        al = e["alert"]
        t = datetime.fromisoformat(e["timestamp"]).timestamp()
        return {"t": int(t), "sid": int(al.get("signature_id", 0)), "sig": str(al.get("signature", ""))[:300],
                "cat": str(al.get("category", ""))[:120], "sev": int(al.get("severity", 3)),
                "src": e.get("src_ip"), "sport": e.get("src_port"), "dst": e.get("dest_ip"), "dport": e.get("dest_port"),
                "proto": e.get("proto"), "app": e.get("app_proto"), "action": al.get("action"), "qname": _qname(e),
                "direction": e.get("direction"), **_flow(e)}
    except (ValueError, KeyError, TypeError, IndexError):
        return None


def _flow(e: dict) -> dict:
    """The side that opened the connection and the other side, as Suricata gives them on the flow (newer versions);
    else nothing, and the packet direction tells (scanners.originator)."""
    f = e.get("flow")
    if isinstance(f, dict) and isinstance(f.get("src_ip"), str) and isinstance(f.get("dest_ip"), str):
        return {"flow_src": f["src_ip"], "flow_dst": f["dest_ip"]}
    return {}


def _qname(e: dict) -> str | None:
    """The name looked up, for an alert on a DNS lookup (Suricata's app-layer details: "dns" with "query" or
    "queries", or "rrname")."""
    d = e.get("dns")
    if not isinstance(d, dict):
        return None
    for k in ("query", "queries"):
        q = d.get(k)
        if isinstance(q, list) and q and isinstance(q[0], dict) and isinstance(q[0].get("rrname"), str):
            return q[0]["rrname"][:253]
    return d["rrname"][:253] if isinstance(d.get("rrname"), str) else None


def credit(a: dict, dev, other, rs, nets=()) -> list[tuple]:
    """Who an alert is on: [(device, via, match, gap)]. A lookup a DNS server made for others (Threat detection,
    DNS servers that look up for others) is credited to the device(s) that connected to the name (via.py); nobody
    matched: the server, marked unknown. Anything else: the device as it is."""
    if not rs or dev not in rs or a.get("app") != "dns":
        return [(dev, None, None, 0)]
    if other and other not in rs and _inside(other, nets):
        return [(other, dev, "direct", 0)]   # an inside device asking the server itself (or its answer): that device
    from . import via
    try:
        m, _ = via.for_alert(dev, a.get("qname"), a["t"], rs)
    except Exception as x:   # noqa: BLE001 - the alert still shows, on the server
        print(f"wsa-web: ids via: {x!r}", flush=True)
        m = []
    return [(c, dev, how, gap) for c, how, gap in m] or [(dev, dev, "unknown", 0)]


ALERTS = _Alerts()


# ---- connection records (Suricata eve "flow" in FLOW_FILE): did a listed address really get through? ----
_SRC_IP = re.compile(rb'"src_ip":"([^"]{1,64})"')


def _connected(e: dict) -> str | None:
    """Why a connection record shows the side that was contacted really answered (None: it did not, or barely).
    UDP: more than 2 packets back (one IKE_SA_INIT reply to a scanner is normal). TCP: the handshake completed and
    the contacted side sent data."""
    f = e.get("flow") or {}
    back = int(f.get("pkts_toclient") or 0)
    proto = str(e.get("proto") or "").upper()
    if proto == "TCP":
        tcp = e.get("tcp") or {}
        try:
            tc = int(str(tcp.get("tcp_flags_tc") or "0"), 16)
        except ValueError:
            tc = 0
        data = tc & 0x08 or int(f.get("bytes_toclient") or 0) > 80 * back
        if tc & 0x12 == 0x12 and back >= 2 and data:
            return "the connection was accepted and data came back"
        return None
    if back > 2:
        return f"it answered ({back} packets back)"
    return None


class _Flows:
    """Connection records Suricata sends when connections end. Kept: those of connections that raised an alert, and
    of later connections from the same address (reputation rules alert once an hour per address), as evidence
    {(started by, contacted): [(start time, why)]} when the contacted side answered. Saved: rare and small."""
    def __init__(self):
        self.watch: dict[str, float] = {}
        self.links: dict[tuple, list] = {}
        self.lock = threading.Lock()
        self.loaded = False
        self.pruned = 0.0
        self.dirty, self.saved = False, 0.0

    def _load(self):
        if self.loaded:
            return
        self.loaded = True
        try:
            with open(LINKS) as f:
                for x in json.load(f):
                    self.links.setdefault((x["src"], x["dst"]), []).append((int(x["t"]), str(x["why"])[:120]))
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def _save(self):
        cut = time.time() - 2 * KEEP
        out = [{"src": s, "dst": d, "t": t, "why": w} for (s, d), lst in self.links.items() for t, w in lst if t > cut]
        try:
            import tempfile
            os.makedirs(STATE_DIR, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".ids-links-")
            with os.fdopen(fd, "w") as f:
                json.dump(out[-5000:], f)
            os.replace(tmp, LINKS)
        except OSError:
            pass

    def flush(self) -> None:
        """Writes the evidence when something changed (the reader calls it after each round; take() at most every
        LINKS_SAVE_EVERY): rewriting the whole file per connection held the reader up for minutes on busy days."""
        if self.dirty:
            self.dirty, self.saved = False, time.time()
            self._save()

    def take(self, raw: bytes, now: float | None = None) -> None:
        alerted = b'"alerted":true' in raw
        if not alerted:
            if not self.watch:
                return
            m = _SRC_IP.search(raw)
            if not m or m.group(1).decode(errors="replace") not in self.watch:
                return
        try:
            e = json.loads(raw)
            if e.get("event_type") != "flow":
                return
            src, dst = str(e["src_ip"]), str(e["dest_ip"])
            start = (e.get("flow") or {}).get("start")
            t = int(datetime.fromisoformat(start).timestamp()) if start else int(now or time.time())
        except (ValueError, KeyError, TypeError):
            return
        now = now or time.time()
        with self.lock:
            self._load()
            if alerted:
                self.watch[src] = now
                if len(self.watch) > 20000:   # a flood of listed addresses: keep the newest
                    for k in sorted(self.watch, key=self.watch.get)[:10000]:
                        del self.watch[k]
            why = _connected(e)
            if why:
                lst = self.links.setdefault((src, dst), [])
                lst.append((t, why))
                del lst[:-20]
                self.dirty = True
            if self.dirty and now - self.saved >= LINKS_SAVE_EVERY:
                self.flush()
            if now - self.pruned > 60:
                self.pruned, cut = now, now - LINK_KEEP
                self.watch = {k: v for k, v in self.watch.items() if v > cut}

    def connected(self, start: str, dev: str, t: int) -> str | None:
        """Evidence that START really connected to DEV from just before T to LINK_KEEP after it."""
        with self.lock:
            self._load()
            for ts, why in reversed(self.links.get((start, dev), ())):
                if t - 60 <= ts <= t + LINK_KEEP:
                    return why
        return None


FLOWS = _Flows()


def _punch(fd: int, length: int) -> bool:
    """Gives the first LENGTH bytes of the file back to the mount without changing its size or where anything is
    (fallocate PUNCH_HOLE | KEEP_SIZE; tmpfs has it). False where it cannot."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        f = libc.fallocate
        f.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong]
        return f(fd, 0x02 | 0x01, 0, length) == 0
    except (OSError, AttributeError):
        return False


def _first_data(fd: int, size: int) -> int:
    """Where the file's data starts (past the holes punched in it already); its end when it holds none."""
    try:
        return os.lseek(fd, 0, os.SEEK_DATA)
    except OSError:   # ENXIO: holes only (or no SEEK_DATA here): nothing to read
        return size


class _FlowReader:
    """Reads the connection-record file every second (whole lines; a line cut off when the area filled is skipped)
    and gives what it read back to the memory-only mount by punching a hole where it was, so nothing Suricata
    writes meanwhile is lost (emptying the file threw away whatever arrived while a slow round was being read).
    Counts what it read per minute, to compare with what Suricata ended."""
    def __init__(self):
        self.pos, self.rest, self.inode, self.freed = None, b"", None, 0
        self.can_punch = True
        self.started = time.time()
        self.per_min: dict[int, int] = {}

    def step(self, now: float | None = None) -> int:
        now = now or time.time()
        try:
            fd = os.open(FLOW_FILE, os.O_RDWR)
        except OSError:
            return 0
        try:
            return self._step(fd, now)
        finally:
            os.close(fd)

    def _step(self, fd: int, now: float) -> int:
        st = os.fstat(fd)
        size = st.st_size
        if self.pos is None or st.st_ino != self.inode or size < self.pos:   # first look, or a new file: from
            self.inode, self.rest, self.freed = st.st_ino, b"", 0              # the first record still in it
            self.pos = _first_data(fd, size)
        if size == self.pos:
            return 0
        os.lseek(fd, self.pos, os.SEEK_SET)
        chunk = os.read(fd, min(size - self.pos, 16 << 20))
        self.pos += len(chunk)
        data = self.rest + chunk
        lines = data.split(b"\n")
        self.rest = lines.pop()
        if len(self.rest) > 1 << 20:   # no end of line in sight: a cut-off record followed by more junk
            self.rest = b""
        n = 0
        for raw in lines:
            i = raw.rfind(b'{"timestamp":')
            if i > 0:   # a record cut off when the area filled, then the next one on the same line: keep the next
                raw = raw[i:]
            if b'"event_type":"flow"' not in raw:
                continue
            n += 1
            try:
                FLOWS.take(raw, now)
            except Exception as x:   # noqa: BLE001 - one odd record never stops the reading
                print(f"wsa-web: ids flow: {x!r}", flush=True)
        FLOWS.flush()
        if n:
            m = int(now // 60)
            self.per_min[m] = self.per_min.get(m, 0) + n
            for k in [k for k in self.per_min if k < m - 120]:
                del self.per_min[k]
        self._free(fd)
        return n

    def _free(self, fd: int) -> None:
        if self.can_punch:
            if self.pos - self.freed >= FLOW_FREE_EVERY:
                if _punch(fd, self.pos):
                    self.freed = self.pos
                else:
                    self.can_punch = False
                    print(f"wsa-web: ids flow: cannot free read parts of {FLOW_FILE}; emptying it when all is read",
                          flush=True)
            return
        # no holes here: empty it, but only when everything in it has been read (never what came meanwhile)
        if self.pos >= FLOW_EMPTY_AT and os.fstat(fd).st_size == self.pos:
            try:
                os.ftruncate(fd, 0)
                self.pos, self.rest = 0, b""
            except OSError as x:
                print(f"wsa-web: ids flow: cannot empty {FLOW_FILE}: {x!r}", flush=True)

    def read_since(self, since: float) -> int:
        return sum(n for m, n in self.per_min.items() if m * 60 >= since)


READER = _FlowReader()


def flow_checks(now: float | None = None, window: int = 3600) -> dict | None:
    """Connections Suricata ended (its stats) against connection records read, since the reader started or in the
    last hour: what the "really connected" check missed. None without recent figures."""
    now = now or time.time()
    since = max(now - window, READER.started + 60)   # whole minutes the reader was there for
    try:
        with open(STATS, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - (256 << 10)))
            data = f.read()
    except OSError:
        return None
    ended, first, last = 0, None, None
    for raw in data.split(b"\n"):
        if b'"stats"' not in raw:
            continue
        try:
            e = json.loads(raw)
            t = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")).timestamp()
            st = e["stats"]["flow"]["end"]["state"]
        except (ValueError, KeyError, TypeError):
            continue
        if t - 60 < since:   # the minute it covers started before we were reading
            continue
        d = [v for k, v in st.items() if k.endswith("_delta") and isinstance(v, int) and v >= 0]
        ended += sum(d)
        first, last = first or t - 60, t
    if last is None or last < now - 300:
        return None
    read = READER.read_since(first)
    missed = max(0, ended - read)
    return {"ended": ended, "read": min(read, ended), "missed": missed, "minutes": round((last - first) / 60),
            "pct": round(100.0 * missed / ended, 1) if ended else 0.0}


def _flow_loop() -> None:
    while True:
        try:
            READER.step()
        except Exception as x:   # noqa: BLE001 - keep reading
            print(f"wsa-web: ids flow: {x!r}", flush=True)
        time.sleep(1)


def start() -> None:
    if os.environ.get("WSA_IDS_FLOWS", "1") != "0":
        threading.Thread(target=_flow_loop, daemon=True, name="ids-flows").start()


def _home_nets() -> list:
    nets = []
    for x in _read_conf()["home"]:
        try:
            nets.append(ipaddress.ip_network(x, strict=False))
        except ValueError:
            pass
    return nets


def _inside(ip, nets) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return any(a in n for n in nets)


def _device_of(a: dict, nets) -> tuple[str | None, str | None]:
    """(device on our network, the other side)."""
    if _inside(a["src"], nets):
        return a["src"], a["dst"]
    if _inside(a["dst"], nets):
        return a["dst"], a["src"]
    return None, a["dst"]


def level(a: dict) -> str | None:
    """Wall level for one alert, or None (not raised)."""
    if QUIET.match(a["sig"]) or a["sev"] >= 3:
        return None
    return "critical" if a["sev"] == 1 else "warning"


def wall_groups(since: int, setting: str = "critical") -> list[dict]:
    """Alert groups for the wall screen (per device and rule). setting "off" turns them off."""
    if setting == "off":
        return []
    nets = _home_nets()
    quiet = silencer()
    from . import vpnusers
    from .detect import resolver_set
    from .wall import note_via
    from . import scanners
    rs = resolver_set()
    scan = scanners.addresses()
    groups: dict[str, dict] = {}
    for a in ALERTS.refresh():
        if a["t"] < since:
            continue
        lv = level(a)
        if not lv:
            continue
        dev0, other = _device_of(a, nets)
        if quiet(a["sid"], dev0, a["sig"], a["t"], a) or scanners.quiet(a, nets, scan):
            continue   # silenced, or a trusted scanner's scan of the inside (listed on the Intrusions page only)
        for dev, via_, match, gap in credit(a, dev0, other, rs, nets):
            if dev != dev0 and quiet(a["sid"], dev, a["sig"], a["t"], a):
                continue
            subj = vpnusers.subject(dev, a["t"]) if dev else other   # a VPN tunnel address: per person
            aid = f"ids|{subj or dev or other}|{a['sid']}"
            g = groups.get(aid)
            if not g:
                g = groups[aid] = {"id": aid, "kind": "ids", "level": lv if setting == "critical" else setting,
                                   "device": dev, "sid": a["sid"], "signature": a["sig"], "category": "ids",
                                   "rule_category": a["cat"], "other": other, "site": other, "count": 0,
                                   "first": a["t"], "last": a["t"], "sev": a["sev"]}
            esc = quiet.escalated(a, dev)
            if esc:   # IP-reputation rules are silenced on this device, but this hit is let through: say why
                g["escalated"] = esc
                if subj and subj.startswith("vpn:"):
                    g["vpn_user"] = subj[4:]
            g["count"] += 1
            if a["t"] >= g["last"]:
                g["device"] = dev       # the newest address (a VPN user's can change)
            g["last"] = max(g["last"], a["t"])
            if other:   # every outside address on the row, not only the first (one may be blocked by now)
                o = g.setdefault("_o", {}).setdefault(other, [0, a["t"], a["t"]])
                o[0] += 1
                o[1], o[2] = min(o[1], a["t"]), max(o[2], a["t"])
            if a.get("qname"):
                g["site"] = a["qname"]   # the name looked up says more than the outside DNS server's address
            if via_:
                note_via(g, SimpleNamespace(via=via_, match=match, gap=gap))
    for g in groups.values():
        others(g)
    return list(groups.values())


def _net(ip: str) -> str | None:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return str(ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 48}", strict=False))


def others(g: dict, cap: int = 20) -> None:
    """A row's outside addresses (from its "_o": ip -> [count, first, last]): "other" becomes the newest; "others"
    lists up to `cap`, newest first; "others_total" counts them all; "others_nets" the /24s (IPv4) or /48s (IPv6)
    holding two or more, a hint to block the range."""
    o = g.pop("_o", None)
    if not o:
        return
    ranked = sorted(o.items(), key=lambda x: -x[1][2])
    g["other"] = ranked[0][0]
    if not g.get("site") or g["site"] in o:   # (a looked-up name stays: it says more than an address)
        g["site"] = g["other"]
    g["others"] = [{"ip": ip, "count": c, "first": f, "last": la} for ip, (c, f, la) in ranked[:cap]]
    g["others_total"] = len(ranked)
    nets: dict = {}
    for ip in o:
        n = _net(ip)
        if n:
            nets[n] = nets.get(n, 0) + 1
    g["others_nets"] = [{"net": n, "count": c} for n, c in sorted(nets.items(), key=lambda x: -x[1]) if c >= 2]


# ---- keeping up: packets the kernel dropped because Suricata fell behind (stats.json, one record a minute) ----
def capture(now: float | None = None, window: int = 3600) -> dict | None:
    """Packets seen and dropped in the last `window` seconds, or None when there are no recent figures."""
    now = now or time.time()
    try:
        with open(STATS, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - (256 << 10)))
            data = f.read()
    except OSError:
        return None
    packets = drops = minutes = 0
    last = None
    for raw in data.split(b"\n"):
        if b'"stats"' not in raw:
            continue
        try:
            e = json.loads(raw)
            t = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00")).timestamp()
            cap = e["stats"]["capture"]
        except (ValueError, KeyError, TypeError):
            continue
        if t < now - window:
            continue
        p, d = cap.get("kernel_packets_delta"), cap.get("kernel_drops_delta")
        if not isinstance(p, int) or not isinstance(d, int) or p < 0 or d < 0:
            continue
        packets, drops, minutes, last = packets + p, drops + d, minutes + 1, t
    if not minutes or last < now - 300:
        return None
    seen = packets + drops
    return {"packets": packets, "drops": drops, "minutes": minutes,
            "pct": round(100.0 * drops / seen, 1) if seen else 0.0}


def enabled() -> bool:
    return _state(SERVICE, "is-enabled") == "enabled"


def box_alert(now: int) -> list[dict]:
    """Turned on, has rules, but not running."""
    if not enabled() or not _rules()["count"]:
        return []
    st = _state(SERVICE, "is-active")
    if st in ("active", "activating", "reloading"):
        c = capture(now) if st == "active" else None
        out = []
        if c and c["pct"] >= DROP_WARN and c["packets"] + c["drops"] >= DROP_MIN_PACKETS:
            out.append({"id": "ids|drops", "kind": "ids_drops", "level": "warning", "pct": c["pct"], "drops": c["drops"],
                        "last": now, "box": True})
        fc = flow_checks(now) if st == "active" else None
        if fc and fc["pct"] >= FLOW_MISS_WARN and fc["ended"] >= FLOW_MISS_MIN:
            out.append({"id": "ids|flows", "kind": "ids_flows_missed", "level": "warning", "pct": fc["pct"],
                        "missed": fc["missed"], "ended": fc["ended"], "last": now, "box": True})
        return out
    return [{"id": "svc|wsa-ids", "kind": "service", "level": "critical", "service": "Intrusion detection",
             "state": st, "last": now, "box": True}]


# ---- API ----
def _status() -> dict:
    from .status import system
    on = enabled()
    upd = _state(UPDATE, "is-active")
    return {"enabled": on, "state": _state(SERVICE, "is-active"), "rules": _rules(),
            "updating": upd in ("activating", "active"), "update_failed": _state(UPDATE, "is-failed") == "failed",
            "home": _read_conf()["home"], "interface": _lan(), "capture": capture() if on else None, "flows": flow_checks() if on else None, "memory": system().get("mem_total"), "silenced": silenced()}


@router.get("")
def get_ids(user: str = Depends(current_user)):
    return _status()


class Settings(BaseModel):
    enabled: bool
    home: list[str] = Field(default=DEFAULT_HOME, min_length=1, max_length=100)


@router.put("")
def put_ids(body: Settings, user: str = Depends(current_user)):
    home = []
    for x in body.home:
        x = x.strip()
        if not x:
            continue
        try:
            home.append(str(ipaddress.ip_network(x, strict=False)))
        except ValueError:
            raise HTTPException(422, f'"{x}" is not an address or subnet (example: 10.0.0.0/8).')
    if not home:
        raise HTTPException(422, "Give at least one network for your own devices.")
    was = _status()
    _write_conf(list(dict.fromkeys(home)))
    if body.enabled:
        if not was["interface"]:
            raise HTTPException(409, "There is no port to watch yet: set up the bridge, or choose Watch only "
                                     "or Gateway in Settings, Network.")
        _ctl("enable", "--now", TIMER)
        _ctl("enable", SERVICE)
        if not _rules()["count"]:
            _ctl("start", "--no-block", UPDATE)       # starts wsa-ids when the rules are in
        elif was["enabled"] and home != was["home"]:
            _ctl("restart", "--no-block", SERVICE)
        else:
            _ctl("start", "--no-block", SERVICE)
    else:
        _ctl("disable", "--now", SERVICE, TIMER)
    if body.enabled != was["enabled"] or home != was["home"]:
        _audit(user, {"enabled": body.enabled, "home": home})
    return _status()


@router.post("/update")
def update_rules(user: str = Depends(current_user)):
    if not enabled():
        raise HTTPException(409, "Turn intrusion detection on first.")
    _ctl("start", "--no-block", UPDATE)
    _audit(user, {"what": "update rules"})
    return _status()


@router.get("/alerts")
def get_alerts(hours: int = Query(24, ge=1, le=168), device: str | None = Query(None, max_length=64),
               sev: int | None = Query(None, ge=1, le=3), quiet: bool = True, limit: int = Query(300, ge=1, le=2000),
               scanner: bool = True, user: str = Depends(current_user)):
    """The alerts, newest first. A trusted scanner's scans of the inside are marked "scanner" (scanner=false leaves
    them out); "scanners" says which are set and how many alerts each quieted in these hours."""
    from .devices import Ident
    from . import scanners
    ident = Ident()
    scan = scanners.addresses(ident)
    quieted: Counter = Counter()
    nets = _home_nets()
    since = time.time() - hours * 3600
    rows, by_sev, sigs, devs = [], Counter(), Counter(), Counter()
    sig_others: dict = {}
    quiet_ = silencer()
    from . import vpnusers
    from .detect import resolver_set
    rs = resolver_set()
    for a in ALERTS.refresh():
        if a["t"] < since:
            continue
        dev0, other = _device_of(a, nets)
        if not quiet and QUIET.match(a["sig"]):
            continue
        sc = scanners.quiet(a, nets, scan)
        if sc:
            quieted[id(sc)] += 1
            if not scanner:
                continue
        cr = credit(a, dev0, other, rs, nets)
        if device and not any(c[0] == device for c in cr) and dev0 != device:
            continue
        by_sev[a["sev"]] += 1
        if sev and a["sev"] != sev:
            continue
        sigs[(a["sid"], a["sig"], a["sev"])] += 1
        if other:
            sig_others.setdefault(a["sid"], set()).add(other)
        dev, via_, match, gap = next((c for c in cr if c[0] == device), cr[0]) if device else cr[0]
        if dev:
            devs[dev] += 1
        row = {**a, "device": dev, "other": other, "quiet": bool(QUIET.match(a["sig"])),
               "silenced": quiet_(a["sid"], dev0, a["sig"], a["t"], a) or quiet_(a["sid"], dev, a["sig"], a["t"], a),
               "family": family(a["sig"]), "reputation": reputation(a["sig"])}
        esc = quiet_.escalated(a, dev0) or (dev != dev0 and quiet_.escalated(a, dev))
        if esc:
            row["escalated"] = esc   # reputation-silenced on this device, but let through (see escalation)
        if sc:
            row["scanner"] = scanners.label(sc)
        if dev and vpnusers.is_vpn(dev):   # a VPN tunnel address: whoever had it when the alert fired
            row["vpn_user"] = vpnusers.user_at(dev, a["t"]) or ""
        if via_:   # a DNS server's lookup for others, credited (the server is kept as "via")
            row.update(via=via_, match=match, gap=abs(gap), also=[c[0] for c in cr if c[0] != dev][:4])
        rows.append(row)
    rows.reverse()
    from . import elkdns
    elkdns.enrich(rows[:limit], ident)   # the PC behind a DC's lookup, from the DNS log (what is known already)
    names = {}
    for ip in ({r["device"] for r in rows[:limit] if r["device"]} | {r["via"] for r in rows[:limit] if r.get("via")}
               | set(dict(devs.most_common(8)))):
        names[ip] = {"name": ident.admin_name(ip) or ident.auto_name(ip), "user": ident.user(ip)}
    for r in rows[:limit]:
        for x in r.get("dnslog") or ():
            if x.get("relay"):   # a DNS relay that is not a PC (Settings, Elk DNS log)
                names[x["ip"]] = {"name": x["relay"], "user": None}
    return {"alerts": rows[:limit], "total": len(rows), "by_sev": {str(k): v for k, v in by_sev.items()},
            "top_rules": [{"sid": s, "sig": g, "sev": v, "count": n, "addresses": len(sig_others.get(s, ()))}
                          for (s, g, v), n in sigs.most_common(8)],
            "top_devices": [{"ip": ip, "count": n} for ip, n in devs.most_common(8)], "names": names,
            "scanners": scanners.summary(scan, quieted)}


class Silence(BaseModel):
    sid: int = Field(ge=1, le=2**32)
    device: str | None = Field(None, max_length=64)
    sig: str = Field("", max_length=300)
    t: int | None = Field(None, ge=0)   # when the alert fired: on a VPN tunnel address, whose it was then
    family: bool = False   # all groups of this reputation-list rule, on this device only
    reputation: bool = False   # every IP-reputation rule (REPUTATION) on this device, with the escalation guards
    sev: int | None = Field(None, ge=1, le=4)   # the alert's severity: more severe hits still alert


@router.get("/silence")
def get_silence(user: str = Depends(current_user)):
    return {"silenced": silenced(), "firewall": sorted(_firewalls())}


def _firewalls() -> set[str]:
    """Addresses that stand for many machines (this box's default gateways): silencing one silences them all."""
    try:
        from .devices import gateways
        return gateways()
    except Exception:
        return set()


@router.post("/silence")
def add_silence(body: Silence, user: str = Depends(admin_user)):
    if body.device is not None:
        try:
            ipaddress.ip_address(body.device)
        except ValueError:
            raise HTTPException(422, "Not a device address.")
    from . import vpnusers
    if body.device and vpnusers.is_vpn(body.device):   # a VPN tunnel address is reused: silence the person
        u = vpnusers.user_at(body.device, body.t)
        if u:
            body.device = "vpn:" + u
    if body.reputation:
        if not reputation(body.sig):
            raise HTTPException(422, "Only IP-reputation rules (CINS, DShield, Spamhaus DROP, Known Compromised, 3CORESec) "
                                     "can be silenced this way.")
        if body.device is None:
            raise HTTPException(422, "IP-reputation rules can only be silenced on one device.")
        entry = {"reputation": True, "device": body.device, "sev": body.sev or 2, "user": user, "t": int(time.time())}
    elif body.family:
        fam = family(body.sig)
        if not fam:
            raise HTTPException(422, "Only reputation-list rules (names ending in \"group\" and a number) can be silenced as a family.")
        if body.device is None:
            raise HTTPException(422, "A family of rules can only be silenced on one device.")
        entry = {"family": fam, "device": body.device, "user": user, "t": int(time.time())}
    else:
        entry = {"sid": body.sid, "device": body.device, "sig": body.sig[:300], "user": user, "t": int(time.time())}
    with _LOCK:
        lst = [x for x in silenced() if _key(x) != _key(entry)]
        lst.append(entry)
        _save_silenced(lst[-500:])
    what = ({"reputation": True, "sev": entry["sev"]} if body.reputation else {"family": entry["family"]} if body.family
            else {"sid": body.sid})
    _audit(user, {"what": "silence", **what, "device": body.device})
    return {"silenced": silenced()}


@router.delete("/silence")
def del_silence(sid: int | None = Query(None, ge=1), family_: str | None = Query(None, alias="family", max_length=300),
                device: str | None = Query(None, max_length=64), reputation_: bool = Query(False, alias="reputation"),
                user: str = Depends(admin_user)):
    if reputation_:
        if device is None or sid is not None or family_ is not None:
            raise HTTPException(422, "Give the device only.")
        key = ("r", device)
    elif (sid is None) == (family_ is None):
        raise HTTPException(422, "Give a rule number or a family.")
    else:
        key = ("f", family_, device) if family_ else ("s", sid, device)
    with _LOCK:
        lst = silenced()
        new = [x for x in lst if _key(x) != key]
        if len(new) == len(lst):
            raise HTTPException(404, "That rule is not silenced.")
        _save_silenced(new)
    _audit(user, {"what": "unsilence", **({"reputation": True} if reputation_ else {"family": family_} if family_
                                          else {"sid": sid}), "device": device})
    return {"silenced": new}
