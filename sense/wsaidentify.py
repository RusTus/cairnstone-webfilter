#!/usr/bin/env python3
"""Identify new devices (opt-in, off by default): ask each new device once who it is, and save the answers.

The passive detector (wsasense.py) only listens. This one, when turned on in the web interface, sends a few
ordinary questions to a device the first time it is seen - the same questions Windows, macOS and printers ask
each other every day. Nothing is scanned: no port scans, no OS fingerprinting, one small burst per device.

  reverse DNS      the company DNS server's name for the address (often the DHCP-registered computer name)
  NetBIOS status   computer name and workgroup/domain (UDP 137)
  mDNS             host name and services, asked directly (UDP 5353)
  UPnP             the device's own description: maker, model, friendly name (SSDP, then its description XML)
  SNMP             sysName and sysDescr with the "public" community (printers, switches, UPS...; UDP 161)
  SMB hello        Windows version, computer and domain name from the server's NTLM challenge (TCP 445).
                   No password is sent and no sign-in is attempted.

Only private addresses (RFC 1918, ULA, link-local) learned by the detector are asked. Results go to
identify.json next to the detector's devices.json; the web interface shows them on the device's page.
Settings: /etc/wsa/identify.conf (enabled=yes|no). "Identify again" requests: /etc/wsa/identify-again.
"""
import concurrent.futures
import http.client
import ipaddress
import json
import os
import random
import socket
import struct
import sys
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wsasense import clean, dns_name  # noqa: E402

SENSE_STATE = os.environ.get("WSA_SENSE_STATE", "/var/lib/wsa/sense/devices.json")
RESULTS = os.environ.get("WSA_IDENTIFY_STATE", os.path.join(os.path.dirname(SENSE_STATE), "identify.json"))
CONF = os.environ.get("WSA_IDENTIFY_CONF", "/etc/wsa/identify.conf")
AGAIN = os.environ.get("WSA_IDENTIFY_AGAIN", "/etc/wsa/identify-again")
PORTS = {"nbns": 137, "mdns": 5353, "ssdp": 1900, "snmp": 161, "smb": 445}
TIMEOUT = 2.0
ONLINE = 15 * 60          # only ask devices heard from in the last 15 minutes
RETRY_AFTER = 24 * 3600   # a device that answered nothing is asked again a day later, at most 3 times
GAP = 2.0                 # seconds between devices: never a burst across the network


def allowed(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (a.is_private or a.is_link_local) and not a.is_multicast and not a.is_unspecified


def _udp(ip: str, port: int, payload: bytes, timeout: float = TIMEOUT, many: bool = False) -> list[bytes]:
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(payload, (ip, port))
        out = []
        end = time.monotonic() + timeout
        while True:
            try:
                data, src = s.recvfrom(65535)
            except (socket.timeout, OSError):
                break
            if src[0] == ip:
                out.append(data)
                if not many:
                    break
            if time.monotonic() > end:
                break
        return out


# ---- reverse DNS ----
_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=2)


def rdns(ip: str) -> dict | None:
    f = _POOL.submit(socket.gethostbyaddr, ip)
    try:
        name = f.result(timeout=4)[0]
    except Exception:
        return None
    return {"name": clean(name.rstrip("."), 253)} if name and name != ip else None


# ---- NetBIOS node status ----
def nbstat_query() -> bytes:
    name = b"*" + b"\x00" * 15
    enc = bytes([32]) + b"".join(bytes([65 + (c >> 4), 65 + (c & 0xF)]) for c in name) + b"\x00"
    return struct.pack("!6H", random.randrange(65536), 0, 1, 0, 0, 0) + enc + b"\x00\x21\x00\x01"


def parse_nbstat(buf: bytes) -> dict | None:
    if len(buf) < 57 or buf[12] != 0x20:
        return None
    off = 12 + 34
    rtype = struct.unpack("!H", buf[off:off + 2])[0]
    if rtype != 0x21:
        return None
    n = buf[off + 10]
    p = off + 11
    out: dict = {}
    for _ in range(min(n, 64)):
        if p + 18 > len(buf):
            break
        nm = buf[p:p + 15].decode("latin-1").strip()
        suffix, flags = buf[p + 15], struct.unpack("!H", buf[p + 16:p + 18])[0]
        p += 18
        group = bool(flags & 0x8000)
        if suffix == 0x00 and not group:
            out.setdefault("name", clean(nm, 15))
        elif suffix == 0x00 and group:
            out.setdefault("domain", clean(nm, 15))
        elif suffix == 0x03 and not group and nm.upper() != out.get("name", "").upper() and not nm.endswith("$"):
            out.setdefault("user", clean(nm, 15))  # only very old systems still publish this
    return out or None


def netbios(ip: str) -> dict | None:
    if ":" in ip:
        return None
    for r in _udp(ip, PORTS["nbns"], nbstat_query()):
        res = parse_nbstat(r)
        if res:
            return res
    return None


# ---- mDNS, asked directly ----
def mdns_query(ip: str) -> bytes:
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa" if ":" not in ip else None
    qs = ["_services._dns-sd._udp.local"] + ([rev] if rev else [])
    body = b""
    for q in qs:
        body += b"".join(bytes([len(x)]) + x.encode() for x in q.split(".")) + b"\x00" + b"\x00\x0c\x00\x01"
    return struct.pack("!6H", random.randrange(65536), 0, len(qs), 0, 0, 0) + body


def parse_mdns_answer(buf: bytes) -> dict | None:
    if len(buf) < 12:
        return None
    qd, an, ns, ar = struct.unpack("!4H", buf[4:12])
    off = 12
    try:
        for _ in range(qd):
            _, off = dns_name(buf, off)
            off += 4
        host, services = None, set()
        for _ in range(min(an + ns + ar, 100)):
            name, off = dns_name(buf, off)
            rtype, _, _, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
            off += 10
            if rtype == 12:
                target, _ = dns_name(buf, off)
                if name.endswith(".in-addr.arpa") or name.endswith(".ip6.arpa"):
                    host = target.rstrip(".").removesuffix(".local")
                elif name.startswith("_services."):
                    services.add(target.split(".")[0].lstrip("_"))
            off += rdlen
    except (ValueError, struct.error, IndexError):
        pass
    out = {}
    if host:
        out["name"] = clean(host, 64)
    if services:
        out["services"] = sorted(services)[:12]
    return out or None


def mdns(ip: str) -> dict | None:
    for r in _udp(ip, PORTS["mdns"], mdns_query(ip)):
        res = parse_mdns_answer(r)
        if res:
            return res
    return None


# ---- UPnP: SSDP search, then the description the device points to (on its own address only) ----
def upnp(ip: str) -> dict | None:
    host = f"[{ip}]" if ":" in ip else ip
    msg = (f"M-SEARCH * HTTP/1.1\r\nHOST: {host}:{PORTS['ssdp']}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
           "ST: upnp:rootdevice\r\n\r\n").encode()
    location = server = None
    for r in _udp(ip, PORTS["ssdp"], msg):
        for line in r.decode("latin-1").split("\r\n"):
            k, _, v = line.partition(":")
            if k.strip().lower() == "location":
                location = v.strip()
            elif k.strip().lower() == "server":
                server = clean(v)
    if not location:
        return {"server": server} if server else None
    out = {"server": server} if server else {}
    u = urllib.parse.urlsplit(location)
    if u.scheme != "http" or u.hostname != ip:
        return out or None  # never fetch anything from another address
    try:
        c = http.client.HTTPConnection(ip, u.port or 80, timeout=3)
        c.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""), headers={"User-Agent": "device-identify"})
        resp = c.getresponse()
        data = resp.read(65536) if resp.status == 200 else b""
        c.close()
    except (OSError, http.client.HTTPException):
        return out or None
    out.update(parse_upnp_xml(data))
    return out or None


def parse_upnp_xml(data: bytes) -> dict:
    if not data or b"<!DOCTYPE" in data[:2048] or b"<!ENTITY" in data:
        return {}
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return {}
    out = {}
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag in ("friendlyName", "manufacturer", "modelName", "modelNumber", "deviceType") and el.text and tag not in out:
            out[tag] = clean(el.text.strip(), 100)
    return out


# ---- SNMP v2c GET sysDescr.0 and sysName.0, community "public" ----
def _tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    ln = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82]) + n.to_bytes(2, "big")
    return bytes([tag]) + ln + body


SYS_DESCR = bytes([0x2B, 6, 1, 2, 1, 1, 1, 0])
SYS_NAME = bytes([0x2B, 6, 1, 2, 1, 1, 5, 0])


def snmp_get(req_id: int) -> bytes:
    binds = b"".join(_tlv(0x30, _tlv(0x06, oid) + b"\x05\x00") for oid in (SYS_DESCR, SYS_NAME))
    pdu = _tlv(0xA0, _tlv(0x02, req_id.to_bytes(4, "big")) + _tlv(0x02, b"\x00") + _tlv(0x02, b"\x00") + _tlv(0x30, binds))
    return _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x04, b"public") + pdu)


def _read_tlv(buf: bytes, off: int) -> tuple[int, bytes, int]:
    tag = buf[off]
    ln = buf[off + 1]
    off += 2
    if ln & 0x80:
        k = ln & 0x7F
        if k > 2:
            raise ValueError("too long")
        ln = int.from_bytes(buf[off:off + k], "big")
        off += k
    if off + ln > len(buf):
        raise ValueError("short")
    return tag, buf[off:off + ln], off + ln


def parse_snmp(buf: bytes) -> dict | None:
    """Walk the varbinds of a GetResponse; keep the two strings we asked for."""
    out = {}
    try:
        _, msg, _ = _read_tlv(buf, 0)
        _, _, p = _read_tlv(msg, 0)          # version
        _, _, p = _read_tlv(msg, p)          # community
        tag, pdu, _ = _read_tlv(msg, p)
        if tag != 0xA2:
            return None
        _, _, q = _read_tlv(pdu, 0)          # request id
        _, err, q = _read_tlv(pdu, q)
        if err != b"\x00":
            return None
        _, _, q = _read_tlv(pdu, q)          # error index
        _, binds, _ = _read_tlv(pdu, q)
        r = 0
        while r < len(binds):
            _, vb, r = _read_tlv(binds, r)
            _, oid, s = _read_tlv(vb, 0)
            vtag, val, _ = _read_tlv(vb, s)
            if vtag != 0x04:
                continue
            text = clean(val.decode("utf-8", "replace").replace("\r", " ").replace("\n", " "), 200)
            if oid == SYS_DESCR and text:
                out["descr"] = text
            elif oid == SYS_NAME and text:
                out["name"] = clean(text, 64)
    except (ValueError, IndexError):
        return out or None
    return out or None


def snmp(ip: str) -> dict | None:
    rid = random.randrange(1, 2**31)
    for r in _udp(ip, PORTS["snmp"], snmp_get(rid)):
        res = parse_snmp(r)
        if res:
            return res
    return None


# ---- SMB hello: negotiate, then an NTLM NEGOTIATE; the server's CHALLENGE names it. No sign-in. ----
NTLM_FLAGS = 0x00000001 | 0x00000004 | 0x00000200 | 0x00008000 | 0x00080000 | 0x00800000 | 0x02000000 | \
    0x20000000 | 0x80000000


def _smb2(cmd: int, msg_id: int, body: bytes) -> bytes:
    hdr = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, cmd, 1, 0, 0, msg_id, 0, 0, 0, b"\x00" * 16)
    pkt = hdr + body
    return struct.pack(">I", len(pkt)) + pkt


def smb_negotiate() -> bytes:
    dialects = (0x0202, 0x0210, 0x0300, 0x0302)
    body = struct.pack("<HHHHI16sQ", 36, len(dialects), 1, 0, 0, os.urandom(16), 0) + \
        b"".join(struct.pack("<H", d) for d in dialects)
    return _smb2(0, 0, body)


def smb_session_setup() -> bytes:
    ntlm = b"NTLMSSP\x00" + struct.pack("<II", 1, NTLM_FLAGS) + b"\x00" * 16 + b"\x00" * 8
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(ntlm), 0) + ntlm
    return _smb2(1, 1, body)


def parse_ntlm_challenge(buf: bytes) -> dict | None:
    i = buf.find(b"NTLMSSP\x00\x02\x00\x00\x00")
    if i < 0 or len(buf) < i + 56:
        return None
    m = buf[i:]
    out: dict = {}
    tlen, _, toff = struct.unpack("<HHI", m[40:48])
    major, minor, build = m[48], m[49], struct.unpack("<H", m[50:52])[0]
    if major:
        out["version"] = f"{major}.{minor}.{build}"
        out["os"] = windows_name(major, minor, build)
    info = m[toff:toff + tlen]
    p = 0
    keys = {1: "computer", 2: "domain", 3: "dns_name", 4: "dns_domain", 5: "forest"}
    while p + 4 <= len(info):
        av, ln = struct.unpack("<HH", info[p:p + 4])
        if av == 0:
            break
        if av in keys:
            out[keys[av]] = clean(info[p + 4:p + 4 + ln].decode("utf-16-le", "replace"), 120)
        p += 4 + ln
    return out or None


def windows_name(major: int, minor: int, build: int) -> str:
    if (major, minor) == (10, 0):
        if build in (14393, 17763, 20348):
            return "Windows 10 or Server"
        if build >= 26100:
            return "Windows 11 or Server 2025"
        return "Windows 11" if build >= 22000 else "Windows 10"
    return {(6, 3): "Windows 8.1", (6, 2): "Windows 8", (6, 1): "Windows 7", (6, 0): "Windows Vista",
            (5, 1): "Windows XP"}.get((major, minor), f"Windows {major}.{minor}")


def _recv_smb(s: socket.socket) -> bytes:
    hdr = b""
    while len(hdr) < 4:
        chunk = s.recv(4 - len(hdr))
        if not chunk:
            raise OSError("closed")
        hdr += chunk
    n = struct.unpack(">I", hdr)[0] & 0xFFFFFF
    if n > 65536:
        raise OSError("too big")
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise OSError("closed")
        data += chunk
    return data


def smb(ip: str) -> dict | None:
    try:
        with socket.create_connection((ip, PORTS["smb"]), timeout=TIMEOUT) as s:
            s.settimeout(TIMEOUT)
            s.sendall(smb_negotiate())
            r = _recv_smb(s)
            if r[:4] != b"\xfeSMB":
                return None
            s.sendall(smb_session_setup())
            return parse_ntlm_challenge(_recv_smb(s))
    except (OSError, struct.error):
        return None


PROBES = {"dns": rdns, "netbios": netbios, "mdns": mdns, "upnp": upnp, "snmp": snmp, "smb": smb}


def identify(ip: str) -> dict:
    """Ask one device everything at once (each probe has its own short timeout)."""
    if not allowed(ip):
        return {}
    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(PROBES)) as ex:
        futs = {k: ex.submit(f, ip) for k, f in PROBES.items()}
        for k, f in futs.items():
            try:
                r = f.result(timeout=10)
            except Exception:
                r = None
            if r:
                out[k] = r
    return out


# ---- the service ----
def enabled() -> bool:
    try:
        with open(CONF) as f:
            return any(line.strip().lower() in ("enabled=yes", "enabled=true", "enabled=1") for line in f)
    except OSError:
        return False


def again_requests() -> dict[str, int]:
    out: dict[str, int] = {}
    try:
        with open(AGAIN) as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2 and parts[1].isdigit():
                    out[parts[0].lower()] = max(out.get(parts[0].lower(), 0), int(parts[1]))
    except OSError:
        pass
    return out


def load(path: str) -> dict:
    try:
        with open(path) as f:
            d = json.load(f)
        return d.get("devices", d) if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save(results: dict) -> None:
    d = os.path.dirname(RESULTS) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".identify-")
    with os.fdopen(fd, "w") as f:
        json.dump({"version": 1, "devices": results}, f, indent=0)
    os.chmod(tmp, 0o644)
    os.replace(tmp, RESULTS)


def best_ip(rec: dict, now: int) -> str | None:
    ips = sorted(((t, ip) for ip, t in (rec.get("ips") or {}).items() if allowed(ip) and ":" not in ip), reverse=True)
    if ips and now - ips[0][0] <= ONLINE:
        return ips[0][1]
    return None


def due(mac: str, rec: dict, res: dict | None, auto: bool, asked: int, now: int) -> bool:
    if asked and (not res or res.get("t", 0) < asked):
        return True  # "Identify again" (works even when automatic identification is off)
    if not auto:
        return False
    if not res:
        return True
    return not res.get("found") and res.get("tries", 0) < 3 and now - res.get("t", 0) > RETRY_AFTER


def run_once(results: dict, now: int | None = None, sleep=time.sleep) -> int:
    """Identify the devices that are due. Returns how many were asked."""
    now = now or int(time.time())
    devices = load(SENSE_STATE)
    auto = enabled()
    asks = again_requests()
    n = 0
    for mac, rec in devices.items():
        res = results.get(mac)
        if not due(mac, rec, res, auto, asks.get(mac, 0), now):
            continue
        ip = best_ip(rec, now) if not asks.get(mac) else best_ip(rec, now) or next(
            (ip for ip in sorted(rec.get("ips") or {}, key=lambda i: -rec["ips"][i]) if allowed(ip)), None)
        if not ip:
            continue
        if n:
            sleep(GAP)
        found = identify(ip)
        results[mac] = {"t": int(time.time()), "ip": ip, "tries": (res or {}).get("tries", 0) + 1,
                        "found": bool(found), **found}
        n += 1
        save(results)
    return n


def main() -> None:
    results = load(RESULTS)
    print(f"device identification: {'on' if enabled() else 'off (turn on in the web interface)'}; "
          f"{len(results)} devices identified before", flush=True)
    while True:
        try:
            run_once(results)
        except Exception as e:  # keep running; a bad record must not stop the service
            print(f"device identification: {e}", file=sys.stderr, flush=True)
        time.sleep(10)


if __name__ == "__main__":
    main()
