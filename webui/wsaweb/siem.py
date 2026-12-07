"""Send the filter's events to a syslog server or SIEM, as they happen.

Sources (each can be turned on): lookups (dns.jsonl), connections (flows.jsonl) - blocked only, or all -, intrusion
alerts (Suricata's eve.json, alerts only) and the admin log (admin.jsonl). Each line goes out as one message:
- RFC 5424 syslog with the event as JSON;
- CEF in syslog (ArcSight, QRadar and the like);
- ECS: one JSON object per line, with Elastic Common Schema field names (Elastic, Logstash, Elastic Agent, Fluent Bit,
  Vector, OpenSearch...), no syslog header;
- GELF 1.1 (Graylog).
Lookups and connections also say who was signed in at the device then, and the computer's name in the domain, when
known. Over UDP, TCP or TLS; with TLS the server's certificate is always checked, against the system's trusted
authorities or a CA given in the settings. Over TCP and TLS each message ends with a newline (GELF: a zero byte), the
usual framing.

Settings: CONF. Where each file was read up to: STATE_DIR/siem-pos.json, so a restart neither loses nor repeats
events. When first turned on, sending starts from the end of the files (no flood of old events).
"""
import json
import os
import re
import socket
import ssl
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .auth import ADMIN_LOG, STATE_DIR, audit, current_user

CONF = os.environ.get("WSA_SIEM_CONF", "/etc/wsa/siem.json")
# ready-made setups for receivers (installed next to the web UI's code)
KITS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "elastic")
KIT_FILES = {"logstash.conf": "text/plain", "kibana-dashboard.ndjson": "application/x-ndjson"}
POS = os.path.join(STATE_DIR, "siem-pos.json")
EVERY = float(os.environ.get("WSA_SIEM_EVERY", "2"))
LOG_DIR = os.environ.get("WSA_LOG_DIR", "/var/log/wsa")
EVE = os.environ.get("WSA_IDS_EVE", "/var/log/wsa/ids/eve.json")
HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$|^[0-9a-fA-F:]{2,39}$")
BATCH = 2000          # lines per file per round
MAX_LINE = 16 << 10   # longer lines are cut
FACILITY = 16         # local0
BLOCKED = ("block", "warn", "audit", "canary")
FORMATS = ("rfc5424", "cef", "ecs", "gelf")
ECS_VERSION = "8.11.0"

router = APIRouter(prefix="/api/siem")
_LOCK = threading.Lock()
_status: dict = {"time": 0, "ok": None, "error": None, "sent": 0}


def _defaults() -> dict:
    return {"enabled": False, "host": "", "port": 514, "transport": "udp", "format": "rfc5424", "ca": "",
            "dns": "blocked", "flows": "blocked", "ids": True, "admin": True}


def load() -> dict:
    d = _defaults()
    try:
        with open(CONF) as f:
            got = json.load(f)
        if isinstance(got, dict):
            d.update({k: got[k] for k in d if k in got})
    except (OSError, ValueError):
        pass
    return d


def _save(d: dict) -> None:
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CONF), prefix=".siem-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, CONF)


def sources(d: dict) -> dict[str, str]:
    """kind -> file, for the sources that are on."""
    out = {}
    if d["dns"] != "off":
        out["dns"] = os.path.join(LOG_DIR, "dns.jsonl")
    if d["flows"] != "off":
        out["flows"] = os.path.join(LOG_DIR, "flows.jsonl")
    if d["ids"]:
        out["ids"] = EVE
    if d["admin"]:
        out["admin"] = ADMIN_LOG
    return out


# ---- formatting ----
def _keep(kind: str, ev: dict, d: dict) -> bool:
    if kind == "dns":
        return d["dns"] == "all" or ev.get("action") in BLOCKED
    if kind == "flows":
        return d["flows"] == "all" or ev.get("action") in BLOCKED
    if kind == "ids":
        return ev.get("event_type") == "alert"
    return True


def _severity(kind: str, ev: dict) -> int:
    """Syslog severity: 4 warning (blocked, intrusion alerts, failed sign-ins), 5 notice (admin changes), 6 info."""
    if kind == "ids":
        return 4 if int((ev.get("alert") or {}).get("severity", 3)) <= 2 else 5
    if kind == "admin":
        return 4 if ev.get("action") == "sign-in" and ev.get("ok") is False else 5
    return 4 if ev.get("action") in BLOCKED else 6


def _cef_escape(v, header=False) -> str:
    s = str(v if v is not None else "").replace("\\", "\\\\").replace("\n", " ").replace("\r", " ")
    return s.replace("|", "\\|") if header else s.replace("=", "\\=")


def _cef(kind: str, ev: dict, sev: int) -> str:
    level = {4: 7, 5: 5, 6: 3}.get(sev, 3)
    if kind == "dns":
        sig, name = "dns-" + str(ev.get("action")), "Lookup " + str(ev.get("action"))
        ext = {"src": ev.get("client"), "dhost": ev.get("name"), "act": ev.get("action"), "cat": ev.get("category"),
               "cs1Label": "group", "cs1": ev.get("group"), "cs2Label": "type", "cs2": ev.get("type"),
               "suser": ev.get("user"), "sntdom": ev.get("domain"), "shost": ev.get("computer")}
    elif kind == "flows":
        sig, name = "conn-" + str(ev.get("action")), "Connection " + str(ev.get("action"))
        ext = {"src": ev.get("client"), "dst": ev.get("server"), "dpt": ev.get("port"), "app": ev.get("proto"),
               "dhost": ev.get("sni"), "act": ev.get("action"), "cat": ev.get("category"), "cs1Label": "group",
               "cs1": ev.get("group"), "suser": ev.get("user"), "sntdom": ev.get("domain"), "shost": ev.get("computer")}
    elif kind == "ids":
        a = ev.get("alert") or {}
        sig, name = "ids-" + str(a.get("signature_id", "")), a.get("signature") or "Intrusion alert"
        ext = {"src": ev.get("src_ip"), "spt": ev.get("src_port"), "dst": ev.get("dest_ip"), "dpt": ev.get("dest_port"),
               "proto": ev.get("proto"), "cat": a.get("category"), "act": a.get("action")}
    else:
        sig, name = "admin-" + str(ev.get("action", "change")), "Admin " + str(ev.get("action", "change"))
        ext = {"suser": ev.get("user"), "src": ev.get("ip"), "act": ev.get("action"),
               "msg": json.dumps({k: v for k, v in ev.items() if k not in ("t", "user", "ip", "action")})[:1000]}
    if ev.get("t"):
        ext["rt"] = int(float(ev["t"]) * 1000)
    head = "|".join(_cef_escape(x, True) for x in ("Cynthology", "Web filter", "1", sig, name, level))
    return "CEF:0|" + head + "|" + " ".join(f"{k}={_cef_escape(v)}" for k, v in ext.items() if v not in (None, ""))


class Who:
    """Who was at a device: the person signed in then and the computer's name in the domain (as on the Activity
    page). Read once per round."""

    def __init__(self):
        try:
            from . import users
            self.binds, self.service, self.dcs = users.snapshot()
            self.names = users.computer_names()
            self._at = users.who_at
        except Exception:  # (never let a names problem stop the sending)
            self.binds, self.service, self.dcs, self.names, self._at = {}, {}, {}, {}, None

    def __call__(self, ip, t) -> dict:
        out = {}
        if not ip or not isinstance(ip, str):
            return out
        if self._at and (self.binds or self.service or self.dcs):
            try:
                w = self._at(ip, int(float(t or time.time())), self.binds, self.service, self.dcs)
            except (TypeError, ValueError):
                w = {}
            if w.get("user"):
                out["user"] = w["user"]
                if w.get("domain"):
                    out["domain"] = w["domain"]
        if ip in self.names:
            out["computer"] = self.names[ip][0]
        return out


def _iso(t) -> str:
    try:
        t = float(t)
    except (TypeError, ValueError):
        t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t % 1 * 1000):03d}Z"


def _eve_time(ts):
    """Suricata's timestamp (2026-12-07T10:00:00.123456+0000) -> seconds; None when it is not one."""
    import datetime
    try:
        return datetime.datetime.strptime(str(ts), "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except ValueError:
        return None


def _num(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _drop_empty(x):
    if isinstance(x, dict):
        out = {k: _drop_empty(v) for k, v in x.items()}
        return {k: v for k, v in out.items() if v not in (None, "", [], {})}
    if isinstance(x, list):
        return [_drop_empty(v) for v in x if v not in (None, "")]
    return x


def _is_ip(s) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(str(s))
        return True
    except ValueError:
        return False


def _text(kind: str, ev: dict) -> str:
    """A short sentence for the event (ECS message, GELF short_message)."""
    who = ev.get("user") or ev.get("computer") or ev.get("client") or ""
    did = {"block": "blocked", "pass": "allowed", "allow": "allowed", "warn": "warned", "audit": "allowed (audit)",
           "canary": "flagged"}.get(ev.get("action"), ev.get("action"))
    if kind == "dns":
        return f"Lookup {did}: {ev.get('name')} by {who}" + (f" ({ev['category']})" if ev.get("category") else "")
    if kind == "flows":
        to = ev.get("sni") or ev.get("server")
        if ev.get("action") == "end":
            return f"Connection ended: {who} to {to}:{ev.get('port')}"
        return f"Connection {did}: {who} to {to}:{ev.get('port')}" + (f" ({ev['category']})" if ev.get("category") else "")
    if kind == "ids":
        a = ev.get("alert") or {}
        return f"Intrusion alert: {a.get('signature') or 'alert'} from {ev.get('src_ip')} to {ev.get('dest_ip')}"
    return f"Admin {ev.get('action', 'change')} by {ev.get('user') or '?'}" + (f" from {ev['ip']}" if ev.get("ip") else "")


def _ecs(kind: str, ev: dict, sev: int, host: str) -> dict:
    """The event with Elastic Common Schema field names; what ECS has no field for is under cynthology.*."""
    action = ev.get("action")
    verdict = "denied" if action in ("block", "warn") else "allowed"
    o: dict = {
        "@timestamp": _iso(_eve_time(ev.get("timestamp")) if kind == "ids" else ev.get("t")),
        "ecs": {"version": ECS_VERSION},
        "message": _text(kind, ev),
        "observer": {"vendor": "Cynthology", "product": "Web Filter", "type": "proxy", "hostname": host},
        "event": {"module": "cynthology_webfilter", "dataset": "cynthology_webfilter." + kind, "kind": "event",
                  "severity": sev, "action": action},
        "labels": {"policy_group": ev.get("group")},
        "cynthology": {"source": kind},
    }
    e = o["event"]
    who = {"name": ev.get("user"), "domain": ev.get("domain")} if kind in ("dns", "flows") else {}
    if kind == "dns":
        e.update(category=["network"], type=["protocol", verdict])
        answers = [a for a in (ev.get("answers") or []) if _is_ip(a)]
        o.update(source={"ip": ev.get("client"), "domain": ev.get("computer")}, client={"ip": ev.get("client")},
                 user=who, network={"protocol": "dns"},
                 dns={"type": "query", "question": {"name": ev.get("name"), "type": ev.get("type")}, "resolved_ip": answers},
                 rule={"category": ev.get("category")},
                 related={"ip": [x for x in [ev.get("client")] + answers if x], "hosts": [ev.get("name")],
                          "user": [ev.get("user")]})
        o["cynthology"].update(category=ev.get("category"), app=ev.get("app"))
    elif kind == "flows":
        proto = str(ev.get("proto") or "").lower()
        e.update(category=["network"], type=["connection", "end" if action == "end" else verdict])
        if ev.get("secs") is not None:
            try:
                e["duration"] = int(float(ev["secs"]) * 1e9)
            except (TypeError, ValueError):
                pass
        up, down = _num(ev.get("bytes_up")), _num(ev.get("bytes_down"))
        o.update(source={"ip": ev.get("client"), "domain": ev.get("computer"), "bytes": up},
                 client={"ip": ev.get("client")},
                 destination={"ip": ev.get("server"), "port": _num(ev.get("port")), "domain": ev.get("sni"), "bytes": down},
                 user=who,
                 network={"transport": "udp" if proto in ("quic", "udp", "dns") else "tcp", "protocol": proto or None,
                          "application": ev.get("app"), "bytes": (up or 0) + (down or 0) if up is not None or down is not None else None},
                 url={"domain": ev.get("sni"), "path": ev.get("path")} if ev.get("sni") else {},
                 tls={"client": {"server_name": ev.get("sni")}} if proto in ("https", "tls", "quic") and ev.get("sni") else {},
                 rule={"category": ev.get("category")},
                 related={"ip": [x for x in (ev.get("client"), ev.get("server")) if x], "hosts": [ev.get("sni")],
                          "user": [ev.get("user")]})
        o["cynthology"].update(category=ev.get("category"), search={"terms": ev.get("search"), "engine": ev.get("engine")},
                               app_found_by=ev.get("how"), alpn=ev.get("alpn"), ech=ev.get("ech"),
                               file=ev.get("file") if isinstance(ev.get("file"), str) else None)
    elif kind == "ids":
        a = ev.get("alert") or {}
        blocked = str(a.get("action", "")).lower() == "blocked"
        e.update(kind="alert", category=["network", "intrusion_detection"], type=["denied" if blocked else "allowed"],
                 action="blocked" if blocked else "alert", severity=_num(a.get("severity")) or sev)
        o.update(source={"ip": ev.get("src_ip"), "port": _num(ev.get("src_port"))},
                 destination={"ip": ev.get("dest_ip"), "port": _num(ev.get("dest_port"))},
                 network={"transport": str(ev.get("proto") or "").lower() or None, "protocol": ev.get("app_proto")},
                 rule={"id": str(a.get("signature_id")) if a.get("signature_id") is not None else None,
                       "name": a.get("signature"), "category": a.get("category"), "ruleset": "suricata"},
                 related={"ip": [x for x in (ev.get("src_ip"), ev.get("dest_ip")) if x]})
        o["labels"] = {}
    else:
        signin = action == "sign-in"
        e.update(category=["authentication"] if signin else ["configuration"],
                 type=["start"] if signin else ["change"])
        if signin and ev.get("ok") is not None:
            e["outcome"] = "success" if ev.get("ok") else "failure"
        details = {k: v for k, v in ev.items() if k not in ("t", "user", "ip", "action")}
        o.update(user={"name": ev.get("user")}, source={"ip": ev.get("ip")} if _is_ip(ev.get("ip")) else {},
                 related={"user": [ev.get("user")], "ip": [ev.get("ip")] if _is_ip(ev.get("ip")) else []})
        o["cynthology"]["details"] = json.dumps(details, separators=(",", ":"))[:4000] if details else None
        o["labels"] = {}
    return _drop_empty(o)


GELF_KEY = re.compile(r"[^\w.\-]")


def _gelf(kind: str, ev: dict, sev: int, host: str) -> dict:
    """GELF 1.1: the event's fields as additional fields (_name), nested ones flattened with dots."""
    t = ev.get("t")
    try:
        ts = float(t) if t is not None else time.time()
    except (TypeError, ValueError):
        ts = time.time()
    out = {"version": "1.1", "host": host, "short_message": _text(kind, ev), "timestamp": round(ts, 3), "level": sev,
           "_source": kind, "_product": "Cynthology Web Filter"}

    def add(prefix, v):
        if isinstance(v, dict):
            for k, x in v.items():
                add(f"{prefix}.{k}" if prefix else str(k), x)
            return
        if v is None or v == "":
            return
        key = "_" + GELF_KEY.sub("_", prefix)
        if key in ("_id", "_source", "_product") or len(out) > 120:
            return
        if isinstance(v, bool):
            v = "true" if v else "false"
        out[key] = v if isinstance(v, (int, float)) else (
            ",".join(map(str, v)) if isinstance(v, list) else str(v))
    for k, v in ev.items():
        if k not in ("t", "timestamp"):
            add(k, v)
    return out


def message(kind: str, raw: str, d: dict, host: str, who: "Who | None" = None) -> bytes | None:
    """One log line -> one message (None: not sent)."""
    try:
        ev = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(ev, dict) or not _keep(kind, ev, d):
        return None
    if who is not None and kind in ("dns", "flows"):
        ev = {**ev, **{k: v for k, v in who(ev.get("client"), ev.get("t")).items() if not ev.get(k)}}
    sev = _severity(kind, ev)
    fmt = d["format"]
    if fmt == "ecs":
        return json.dumps(_ecs(kind, ev, sev, host), separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace")
    if fmt == "gelf":
        g = _gelf(kind, ev, sev, host)
        b = json.dumps(g, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace")
        while len(b) > 8000 and len(g) > 6:   # (one UDP datagram, no chunking: the longest fields go first)
            g.pop(max((k for k in g if k.startswith("_") and k not in ("_source", "_product")), key=lambda k: len(str(g[k]))))
            b = json.dumps(g, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace")
        return b
    ts = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime())
    ts = ts[:-2] + ":" + ts[-2:]
    body = _cef(kind, ev, sev) if fmt == "cef" else json.dumps({"source": kind, **ev}, separators=(",", ":"))
    line = f"<{FACILITY * 8 + sev}>1 {ts} {host} web-filter - {kind} - {body}"
    return line.encode("utf-8", "replace")[:MAX_LINE]


# ---- sending ----
class Sender:
    def __init__(self, d: dict):
        self.d, self.sock = d, None

    def _ctx(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if self.d["ca"].strip():
            ctx = ssl.create_default_context(cadata=self.d["ca"])  # only this CA (pinning)
        return ctx

    def connect(self) -> None:
        h, p = self.d["host"], int(self.d["port"])
        if self.d["transport"] == "udp":
            info = socket.getaddrinfo(h, p, type=socket.SOCK_DGRAM)[0]
            self.sock = socket.socket(info[0], socket.SOCK_DGRAM)
            self.sock.connect(info[4])
        else:
            s = socket.create_connection((h, p), timeout=10)
            self.sock = self._ctx().wrap_socket(s, server_hostname=h) if self.d["transport"] == "tls" else s

    def send(self, msgs: list[bytes]) -> None:
        if not msgs:
            return
        if self.sock is None:
            self.connect()
        try:
            if self.d["transport"] == "udp":
                for m in msgs:
                    self.sock.send(m[:8192])
            else:
                end = b"\0" if self.d["format"] == "gelf" else b"\n"
                self.sock.sendall(b"".join(m + end for m in msgs))
        except OSError:
            self.close()
            raise

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None


def _load_pos() -> dict:
    try:
        with open(POS) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_pos(p: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".siem-")
    with os.fdopen(fd, "w") as f:
        json.dump(p, f)
    os.replace(tmp, POS)


def pump(d: dict, sender: Sender, pos: dict) -> int:
    """Reads what is new in each source and sends it. A file is only marked read once its lines were sent."""
    host = socket.gethostname()
    sent = 0
    who = Who() if d["dns"] != "off" or d["flows"] != "off" else None
    for kind, path in sources(d).items():
        try:
            st = os.stat(path)
        except OSError:
            continue
        p = pos.get(kind)
        if not p or p.get("inode") != st.st_ino or st.st_size < p.get("pos", 0):
            # first time: start at the end; a new (rotated) file: from its start
            pos[kind] = p = {"inode": st.st_ino, "pos": st.st_size if not p else 0}
        if st.st_size <= p["pos"]:
            continue
        with open(path, "rb") as f:
            f.seek(p["pos"])
            data = f.read(min(st.st_size - p["pos"], BATCH * 1024))
        lines = data.split(b"\n")
        rest = lines.pop()
        lines = lines[:BATCH]
        used = sum(len(x) + 1 for x in lines)
        if not lines and len(rest) > MAX_LINE * 4:  # a line too long to ever finish: skip it
            used = len(rest)
        msgs = [m for m in (message(kind, x.decode("utf-8", "replace"), d, host, who) for x in lines if x.strip()) if m]
        sender.send(msgs)
        p["pos"] += used
        sent += len(msgs)
    return sent


def _loop() -> None:
    sender, conf = None, None
    pos = _load_pos()
    while True:
        time.sleep(EVERY)
        try:
            d = load()
            if not d["enabled"] or not d["host"]:
                if sender:
                    sender.close()
                    sender = None
                continue
            if d != conf:
                if sender:
                    sender.close()
                sender, conf = Sender(d), d
            with _LOCK:
                n = pump(d, sender, pos)
                _save_pos(pos)
            _status.update({"time": int(time.time()), "ok": True, "error": None, "sent": _status["sent"] + n})
        except (OSError, ssl.SSLError, ValueError) as e:
            _status.update({"time": int(time.time()), "ok": False, "error": str(e)})
            time.sleep(min(30, EVERY * 5))
        except Exception as e:  # never let one bad round stop it for good
            _status.update({"time": int(time.time()), "ok": False, "error": f"internal: {e}"})


def start() -> None:
    if EVERY > 0:
        threading.Thread(target=_loop, daemon=True, name="siem").start()


# ---- API ----
class Settings(BaseModel):
    enabled: bool = False
    host: str = Field(default="", max_length=253)
    port: int = Field(default=514, ge=1, le=65535)
    transport: str = "udp"
    format: str = "rfc5424"
    ca: str = Field(default="", max_length=20000)
    dns: str = "blocked"
    flows: str = "blocked"
    ids: bool = True
    admin: bool = True


def _clean(b: Settings) -> dict:
    d = b.model_dump()
    d["host"] = d["host"].strip()
    if d["transport"] not in ("udp", "tcp", "tls"):
        raise HTTPException(422, "UDP, TCP or TLS.")
    if d["format"] not in FORMATS:
        raise HTTPException(422, "Unknown format.")
    if d["dns"] not in ("off", "blocked", "all") or d["flows"] not in ("off", "blocked", "all"):
        raise HTTPException(422, "Off, blocked only or all.")
    if d["host"] and not HOST.match(d["host"]):
        raise HTTPException(422, "Give the server's name or address.")
    if d["enabled"] and not d["host"]:
        raise HTTPException(422, "Give the server's name or address.")
    if d["ca"].strip():
        if d["transport"] != "tls":
            d["ca"] = ""
        else:
            try:
                ssl.create_default_context(cadata=d["ca"])
            except (ssl.SSLError, ValueError):
                raise HTTPException(422, "The CA certificate is not a valid PEM certificate.")
    return d


@router.get("")
def get_siem(user: str = Depends(current_user)):
    return {**load(), "status": dict(_status)}


@router.put("")
def put_siem(body: Settings, user: str = Depends(current_user)):
    d = _clean(body)
    _save(d)
    audit(user, "siem", enabled=d["enabled"], host=d["host"], transport=d["transport"], format=d["format"])
    return get_siem(user)


@router.post("/test")
def test(user: str = Depends(current_user)):
    d = load()
    if not d["host"]:
        raise HTTPException(409, "Save the server first.")
    ev = {"t": int(time.time()), "action": "test", "user": user, "text": "Test message from the web filter"}
    m = message("admin", json.dumps(ev), d, socket.gethostname())
    s = Sender(d)
    try:
        s.send([m])
    except (OSError, ssl.SSLError) as e:
        raise HTTPException(502, f"Could not send: {e}")
    finally:
        s.close()
    return {"sent": True, "udp": d["transport"] == "udp"}


@router.get("/kit/{name}")
def kit(name: str, user: str = Depends(current_user)):
    """The Logstash setup and the Kibana dashboard for the ECS format, to download."""
    if name not in KIT_FILES or not os.path.isfile(os.path.join(KITS, name)):
        raise HTTPException(404, "No such file.")
    return FileResponse(os.path.join(KITS, name), media_type=KIT_FILES[name], filename="cynthology-webfilter-" + name)
