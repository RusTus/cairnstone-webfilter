#!/usr/bin/env python3
"""Device detector (wsa-sense): learns what each device on the LAN is, by listening only.

It reads the announcements devices already make - DHCP (name, vendor tag, option list),
mDNS / Bonjour (names, models, services), NetBIOS name registrations (Windows names), SSDP / UPnP
(product strings) and ARP (which address each device uses) - and keeps one record per MAC address in
/var/lib/wsa/devices.json. It never sends anything. A kernel socket filter passes it only those packets.

It listens to what comes in on both bridge ports and notes the side: LAN (behind the filter) or WAN (outside it).
On the WAN port only senders with private addresses count, so a modem's or provider's network does not fill the list.
"""
import ipaddress
import json
import os
import re
import select
import socket
import struct
import sys
import tempfile
import time

STATE = os.environ.get("WSA_SENSE_STATE", "/var/lib/wsa/devices.json")
OUI_FILE = os.environ.get("WSA_OUI", "/var/lib/wsa/oui.txt")
BRIDGE_CONF = os.environ.get("WSA_BRIDGE_CONF", "/etc/wsa/bridge")
MAX_DEVICES = 5000
MAX_ITEMS = 12  # per list (names, services...)
MAX_STR = 120
SAVE_EVERY = 15
ETH_P_ALL = 0x0003
SO_ATTACH_FILTER = 26

# ---- kernel socket filter (classic BPF): ARP, and UDP to/from DHCP, NetBIOS name, mDNS, SSDP, DHCPv6 ----
PORTS = (67, 68, 137, 1900, 5353, 546, 547)


def bpf_program() -> list[tuple[int, int, int, int]]:
    """Returns (code, jt, jf, k) instructions. Plain Ethernet frames (no VLAN tag), IPv4 or IPv6 without
    extension headers."""
    LDH, LDB, LDXB_MSH, LDH_IND, JEQ, JSET, RET = 0x28, 0x30, 0xB1, 0x48, 0x15, 0x45, 0x06
    prog: list = []
    labels: dict[str, int] = {}

    def emit(code, k=0, jt=None, jf=None):
        prog.append([code, jt, jf, k])

    def label(name):
        labels[name] = len(prog)

    emit(LDH, 12)                                # ethertype
    emit(JEQ, 0x0806, "accept", None)            # ARP
    emit(JEQ, 0x0800, None, "ip6")
    emit(LDB, 23)                                # IPv4 protocol
    emit(JEQ, 17, None, "reject")
    emit(LDH, 20)                                # fragment offset
    emit(JSET, 0x1FFF, "reject", None)
    emit(LDXB_MSH, 14)                           # X = IPv4 header length
    emit(LDH_IND, 14)                            # source port
    for p in PORTS:
        emit(JEQ, p, "accept", None)
    emit(LDH_IND, 16)                            # destination port
    for p in PORTS:
        emit(JEQ, p, "accept", None)
    prog.append([RET, None, None, 0])            # reject
    label("ip6")
    emit(JEQ, 0x86DD, None, "reject")
    emit(LDB, 20)                                # IPv6 next header
    emit(JEQ, 17, None, "reject")
    emit(LDH, 54)                                # source port
    for p in PORTS:
        emit(JEQ, p, "accept", None)
    emit(LDH, 56)                                # destination port
    for p in PORTS:
        emit(JEQ, p, "accept", None)
    label("reject")
    prog.append([RET, None, None, 0])
    label("accept")
    prog.append([RET, None, None, 2048])         # first 2 KB of the packet is plenty
    out = []
    for i, (code, jt, jf, k) in enumerate(prog):
        rel = lambda t: 0 if t is None else labels[t] - i - 1  # noqa: E731
        out.append((code, rel(jt), rel(jf), k))
    return out


def attach_filter(sock: socket.socket) -> None:
    prog = bpf_program()
    blob = b"".join(struct.pack("HBBI", *ins) for ins in prog)
    import ctypes
    buf = ctypes.create_string_buffer(blob)
    fprog = struct.pack("HL", len(prog), ctypes.addressof(buf))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)  # the kernel copies the program


# ---- small helpers ----
def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def clean(s, limit: int = MAX_STR) -> str:
    if isinstance(s, bytes):
        s = s.decode("utf-8", "replace")
    s = "".join(c for c in s if c.isprintable()).strip()
    return s[:limit]


_MAC_SUFFIX = re.compile(r"\s*\[[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\]$")


def strip_mac(name: str) -> str:
    """Linux (Avahi) adds the MAC to its workstation name: "ubuntu [00:0c:29:..]" -> "ubuntu"."""
    return _MAC_SUFFIX.sub("", name)


def is_private_mac(mac: str) -> bool:
    """Locally administered (randomized "private Wi-Fi address" on phones and laptops)."""
    return bool(int(mac[:2], 16) & 0x02)


def usable_mac(mac: str) -> bool:
    first = int(mac[:2], 16)
    return mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") and not first & 0x01


# ---- DHCP (v4) ----
def parse_dhcp(udp: bytes) -> dict | None:
    if len(udp) < 240 or udp[236:240] != b"\x63\x82\x53\x63":
        return None
    op = udp[0]
    out: dict = {"op": op, "chaddr": mac_str(udp[28:34]), "yiaddr": socket.inet_ntoa(udp[16:20]),
                 "ciaddr": socket.inet_ntoa(udp[12:16])}
    i = 240
    while i < len(udp):
        code = udp[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(udp):
            break
        ln = udp[i + 1]
        val = udp[i + 2:i + 2 + ln]
        i += 2 + ln
        if code == 53 and val:
            out["type"] = val[0]
        elif code == 12:
            out["hostname"] = clean(val, 64)
        elif code == 60:
            out["vendor"] = clean(val)
        elif code == 55:
            out["prl"] = ",".join(str(x) for x in val)
        elif code == 50 and ln == 4:
            out["requested"] = socket.inet_ntoa(val)
        elif code == 81 and ln > 3:
            name = val[3:]
            # flags bit 2 (E) = DNS wire format
            out["fqdn"] = clean(dns_name(name, 0)[0] if val[0] & 0x04 else name, 120)
        elif code == 77:
            out["user_class"] = clean(val)
    return out


# ---- DNS names (mDNS) ----
def dns_name(buf: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    labels = []
    end = None
    while off < len(buf):
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(buf) or depth > 10:
                raise ValueError("bad pointer")
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if end is None:
                end = off + 2
            name, _ = dns_name(buf, ptr, depth + 1)
            labels.append(name)
            off = end
            return ".".join(x for x in labels if x), end
        labels.append(buf[off + 1:off + 1 + ln].decode("utf-8", "replace"))
        off += 1 + ln
    return ".".join(labels), (end if end is not None else off)


def parse_mdns(udp: bytes) -> dict:
    """Names, models and services a device announces about itself (answers and additional records)."""
    out: dict = {"hostnames": set(), "names": set(), "services": set(), "txt": {}, "addrs": set()}
    if len(udp) < 12:
        return out
    flags = struct.unpack("!H", udp[2:4])[0]
    qd, an, ns, ar = struct.unpack("!4H", udp[4:12])
    off = 12
    for _ in range(qd):
        _, off = dns_name(udp, off)
        off += 4
    if not flags & 0x8000:  # a query: only its answers (known-answer lists) would be about others
        return out
    for _ in range(min(an + ns + ar, 200)):
        name, off = dns_name(udp, off)
        if off + 10 > len(udp):
            break
        rtype, _, _, rdlen = struct.unpack("!HHIH", udp[off:off + 10])
        off += 10
        rdata_off = off
        off += rdlen
        if rtype == 12:  # PTR: service type -> instance "Rob's MacBook._airplay._tcp.local"
            target, _ = dns_name(udp, rdata_off)
            svc = name.lower().removesuffix(".local")
            if svc.startswith("_") and "._" in svc and not svc.startswith("_services"):
                out["services"].add(svc.split(".")[0].lstrip("_"))
                inst = target.split("._")[0]
                if inst:
                    out["names"].add(clean(inst, 64))
        elif rtype == 33 and rdlen > 6:  # SRV -> host name
            host, _ = dns_name(udp, rdata_off + 6)
            out["hostnames"].add(clean(host.removesuffix(".local").removesuffix("."), 64))
        elif rtype == 1 and rdlen == 4:
            if name.endswith(".local") and "._" not in name:
                out["hostnames"].add(clean(name.removesuffix(".local"), 64))
                out["addrs"].add(socket.inet_ntoa(udp[rdata_off:rdata_off + 4]))
        elif rtype == 16:  # TXT
            p = rdata_off
            while p < rdata_off + rdlen:
                ln = udp[p]
                item = udp[p + 1:p + 1 + ln].decode("utf-8", "replace")
                p += 1 + ln
                if "=" in item:
                    k, v = item.split("=", 1)
                    k = k.lower()
                    if k in ("model", "md", "fn", "ty", "usb_mfg", "usb_mdl", "manufacturer", "product", "am",
                             "rpmd", "deviceid") and v:
                        if k == "deviceid":
                            continue
                        out["txt"][k] = clean(v, 80)
    out["hostnames"].discard("")
    return out


# ---- NetBIOS name service ----
def nb_decode(enc: bytes) -> tuple[str, int]:
    if len(enc) != 32:
        return "", 0
    raw = bytes(((enc[i] - 65) << 4) | (enc[i + 1] - 65) for i in range(0, 32, 2))
    return clean(raw[:15].decode("latin-1").rstrip(), 15), raw[15]


def parse_nbns(udp: bytes) -> dict | None:
    """Name registrations / refreshes (a Windows PC announcing its own name)."""
    if len(udp) < 12 + 34:
        return None
    flags = struct.unpack("!H", udp[2:4])[0]
    opcode = (flags >> 11) & 0xF
    if flags & 0x8000 or opcode not in (5, 8, 9):
        return None
    if udp[12] != 32:
        return None
    name, suffix = nb_decode(udp[13:45])
    if not name or name.startswith("\x01"):
        return None
    return {"name": name, "suffix": suffix}


# ---- SSDP ----
def parse_ssdp(udp: bytes) -> dict | None:
    try:
        text = udp[:1500].decode("latin-1")
    except Exception:
        return None
    first = text.split("\r\n", 1)[0]
    if not (first.startswith("NOTIFY") or first.startswith("M-SEARCH") or first.startswith("HTTP/1.1 200")):
        return None
    out = {}
    for line in text.split("\r\n")[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip().upper()
        if k in ("SERVER", "USER-AGENT", "X-FRIENDLY-NAME", "X-MODELNAME", "MODEL"):
            out[k.lower()] = clean(v)
    return out or None


# ---- what kind of device / OS (our own heuristics from public behaviour) ----
def guess(dev: dict) -> tuple[str | None, str | None]:
    """(os, kind) from everything known about a device."""
    vendor = (dev.get("dhcp_vendor") or "").lower()
    prl = dev.get("dhcp_prl") or ""
    model = " ".join(v for k, v in (dev.get("mdns_txt") or {}).items() if k in ("model", "md", "am", "rpmd")).lower()
    names = " ".join((dev.get("names") or {}).keys()).lower()
    services = set(dev.get("services") or [])
    ssdp = " ".join(dev.get("ssdp") or []).lower()
    maker = (dev.get("maker") or "").lower()
    os_, kind = None, None
    if vendor.startswith("msft") or "windows" in ssdp:
        os_, kind = "Windows", "Computer"
    elif vendor.startswith("android-dhcp"):
        os_, kind = "Android " + vendor.split("-")[-1], "Phone or tablet"
    elif "android" in vendor or "android" in names:
        os_, kind = "Android", "Phone or tablet"
    elif "iphone" in model or "iphone" in names:
        os_, kind = "iOS", "Phone"
    elif "ipad" in model or "ipad" in names:
        os_, kind = "iPadOS", "Tablet"
    elif "appletv" in model or "apple tv" in names:
        os_, kind = "tvOS", "TV / media"
    elif "watch" in model and "apple" in maker:
        os_, kind = "watchOS", "Watch"
    elif any(m in model for m in ("macbook", "imac", "macmini", "mac mini", "macpro", "mac1", "mac14", "mac15",
                                  "mac16")) or "macbook" in names or "imac" in names:
        os_, kind = "macOS", "Computer"
    elif prl.startswith("1,121,3,6,15,") and "119,252" in prl:
        os_, kind = "Apple (iOS or macOS)", None
    elif "chromecast" in model or "googlecast" in services:
        os_, kind = "Google Cast", "TV / media"
    elif "roku" in ssdp or "roku" in model:
        os_, kind = "Roku", "TV / media"
    elif "xbox" in ssdp or "xbox" in names:
        os_, kind = "Xbox", "Game console"
    elif "playstation" in ssdp or "ps5" in names or "ps4" in names:
        os_, kind = "PlayStation", "Game console"
    elif vendor.startswith("dhcpcd") or "linux" in vendor:
        os_ = "Linux"
    elif vendor.startswith("udhcp"):
        os_, kind = "Embedded Linux", "Device"
    elif "workstation" in services:  # Avahi publishes this on Linux desktops
        os_, kind = "Linux", "Computer"
    if any(s in services for s in ("ipp", "ipps", "printer", "pdl-datastream", "scanner", "uscan")) or \
            "printer" in ssdp or "printer" in names:
        kind = "Printer"
    elif ("airplay" in services or "raop" in services) and kind is None:
        kind = "TV / speaker"
    if kind is None:
        if any(n in names for n in ("desktop-", "laptop-", "-pc", "pc-")) or (os_ == "Windows"):
            kind = "Computer"
        elif any(n in names for n in ("galaxy", "pixel", "iphone", "-phone", "oneplus", "redmi")):
            kind = "Phone"
    if os_ is None and kind is None and (dev.get("private_mac")):
        kind = "Phone or laptop (private address)"
    return os_, kind


# ---- the record store ----
class Devices:
    def __init__(self, path: str = STATE, oui: dict | None = None):
        self.path = path
        self.oui = oui if oui is not None else load_oui()
        self.data: dict[str, dict] = {}
        self.dirty = False
        self.own: set[str] = set()   # this box's own ports: never given a side
        try:
            with open(path) as f:
                self.data = json.load(f).get("devices", {})
            for d in self.data.values():  # tidy records written by older versions
                names: dict = {}
                for n, srcs in d.get("names", {}).items():
                    for src in srcs:
                        names.setdefault(strip_mac(n), [])
                        if src not in names[strip_mac(n)]:
                            names[strip_mac(n)].append(src)
                d["names"] = names
                if str(d.get("dhcp_vendor", "")).startswith("PXEClient"):
                    d["pxe"] = d.pop("dhcp_vendor")
        except (OSError, ValueError):
            pass

    def dev(self, mac: str, now: int) -> dict | None:
        if not usable_mac(mac):
            return None
        d = self.data.get(mac)
        if d is None:
            if len(self.data) >= MAX_DEVICES:
                oldest = min(self.data, key=lambda m: self.data[m].get("last", 0))
                del self.data[oldest]
            d = self.data[mac] = {"mac": mac, "first": now, "last": now, "ips": {}, "names": {},
                                  "private_mac": is_private_mac(mac)}
            maker = None if d["private_mac"] else self.oui.get(mac.replace(":", "")[:6].upper())
            if maker:
                d["maker"] = maker
            self.dirty = True
        if now - d.get("last", 0) > 60:
            d["last"] = now
            self.dirty = True
        return d

    def _set(self, d: dict, key: str, value) -> None:
        if value and d.get(key) != value:
            d[key] = value
            self.dirty = True

    def _add_name(self, d: dict, name: str, source: str) -> None:
        name = strip_mac(clean(name, 64))
        if not name or name.lower() in ("localhost", "unknown", "(none)"):
            return
        srcs = d["names"].setdefault(name, [])
        if source not in srcs:
            srcs.append(source)
            if len(d["names"]) > MAX_ITEMS:
                d["names"].pop(next(iter(d["names"])))
            self.dirty = True

    def _add_ip(self, d: dict, ip: str, now: int) -> None:
        if not ip or ip in ("0.0.0.0", "255.255.255.255") or ip.startswith(("169.254.", "fe80:")):
            return
        # an address belongs to one device at a time
        for other in self.data.values():
            if other is not d and ip in other["ips"]:
                del other["ips"][ip]
        if now - d["ips"].get(ip, 0) > 60:
            d["ips"][ip] = now
            if len(d["ips"]) > MAX_ITEMS:
                d["ips"].pop(min(d["ips"], key=d["ips"].get))
            self.dirty = True

    def _add_list(self, d: dict, key: str, items) -> None:
        cur = d.setdefault(key, [])
        for it in items:
            if it and it not in cur and len(cur) < MAX_ITEMS:
                cur.append(it)
                self.dirty = True

    # one frame that came in on a bridge port; `side`: "lan" or "wan", the port it came in on; `port`: its name
    # (kept too, so the web interface follows a WAN/LAN swap at once: the side comes from the port's role now)
    def frame(self, buf: bytes, now: int, side: str = "lan", port: str | None = None) -> None:
        if len(buf) < 14:
            return
        src = mac_str(buf[6:12])
        if side == "wan" and not private_sender(buf):
            return
        try:
            self._frame(buf, src, now)
        finally:
            d = self.data.get(src)
            if d is not None and src not in self.own and (d.get("side") != side or (port and d.get("port") != port)):
                d["side"] = side
                if port:
                    d["port"] = port
                self.dirty = True

    def _frame(self, buf: bytes, src: str, now: int) -> None:
        etype = struct.unpack("!H", buf[12:14])[0]
        if etype == 0x0806 and len(buf) >= 42:
            sha, spa = mac_str(buf[22:28]), socket.inet_ntoa(buf[28:32])
            d = self.dev(sha, now)
            if d:
                self._add_ip(d, spa, now)
            return
        if etype == 0x0800 and len(buf) >= 34:
            ihl = (buf[14] & 0x0F) * 4
            if buf[23] != 17:
                return
            src_ip = socket.inet_ntoa(buf[26:30])
            udp_off = 14 + ihl
        elif etype == 0x86DD and len(buf) >= 62:
            if buf[20] != 17:
                return
            src_ip = socket.inet_ntop(socket.AF_INET6, buf[22:38])
            udp_off = 54
        else:
            return
        if len(buf) < udp_off + 8:
            return
        sport, dport = struct.unpack("!HH", buf[udp_off:udp_off + 4])
        payload = buf[udp_off + 8:]
        try:
            if dport == 67 or sport == 67:
                self.dhcp(payload, src, now)
            elif sport == 5353 or dport == 5353:
                self.mdns(payload, src, src_ip, now)
            elif dport == 137 and sport == 137:
                self.nbns(payload, src, src_ip, now)
            elif sport == 1900 or dport == 1900:
                self.ssdp(payload, src, src_ip, now)
            elif dport == 547:
                self.dhcp6(payload, src, now)
        except (ValueError, IndexError, struct.error, UnicodeError):
            pass

    def dhcp(self, payload: bytes, src: str, now: int) -> None:
        p = parse_dhcp(payload)
        if not p:
            return
        if p["op"] == 1:  # from the client
            d = self.dev(p["chaddr"], now)
            if not d:
                return
            if p.get("hostname"):
                self._add_name(d, p["hostname"], "DHCP")
            if p.get("fqdn"):
                self._add_name(d, p["fqdn"].split(".")[0], "DHCP")
            vendor = p.get("vendor")
            if vendor and vendor.startswith("PXEClient"):
                # the network-boot firmware asking before the system starts - not the system itself
                self._set(d, "pxe", vendor)
            else:
                self._set(d, "dhcp_vendor", vendor)
            self._set(d, "dhcp_prl", p.get("prl"))
            if p.get("ciaddr") != "0.0.0.0":
                self._add_ip(d, p["ciaddr"], now)
        elif p.get("type") == 5:  # ACK from the server: the address the client now has
            d = self.dev(p["chaddr"], now)
            if d:
                self._add_ip(d, p["yiaddr"], now)

    def dhcp6(self, payload: bytes, src: str, now: int) -> None:
        d = self.dev(src, now)
        if not d or len(payload) < 4:
            return
        off = 4
        while off + 4 <= len(payload):
            code, ln = struct.unpack("!HH", payload[off:off + 4])
            val = payload[off + 4:off + 4 + ln]
            off += 4 + ln
            if code == 39 and ln > 1:  # client FQDN
                name, _ = dns_name(val, 1)
                if name:
                    self._add_name(d, name.split(".")[0], "DHCPv6")
            elif code == 16 and ln > 6:  # vendor class
                self._set(d, "dhcp6_vendor", clean(val[6:]))

    def mdns(self, payload: bytes, src: str, src_ip: str, now: int) -> None:
        m = parse_mdns(payload)
        if not (m["hostnames"] or m["names"] or m["services"] or m["txt"]):
            return
        d = self.dev(src, now)
        if not d:
            return
        self._add_ip(d, src_ip, now)
        for h in m["hostnames"]:
            self._add_name(d, h, "mDNS")
        for n in m["names"]:
            self._add_name(d, n, "mDNS")
        self._add_list(d, "services", sorted(m["services"]))
        if m["txt"]:
            txt = d.setdefault("mdns_txt", {})
            for k, v in m["txt"].items():
                if txt.get(k) != v:
                    txt[k] = v
                    self.dirty = True

    def nbns(self, payload: bytes, src: str, src_ip: str, now: int) -> None:
        n = parse_nbns(payload)
        if not n:
            return
        d = self.dev(src, now)
        if not d:
            return
        self._add_ip(d, src_ip, now)
        if n["suffix"] in (0x00, 0x20):
            self._add_name(d, n["name"], "NetBIOS")
        elif n["suffix"] in (0x1C, 0x1E, 0x1B, 0x1D):
            self._set(d, "workgroup", n["name"])

    def ssdp(self, payload: bytes, src: str, src_ip: str, now: int) -> None:
        s = parse_ssdp(payload)
        if not s:
            return
        d = self.dev(src, now)
        if not d:
            return
        self._add_ip(d, src_ip, now)
        self._add_list(d, "ssdp", [v for k, v in s.items() if k in ("server", "user-agent")])
        for k in ("x-friendly-name",):
            if s.get(k):
                self._add_name(d, s[k], "UPnP")

    def finish(self) -> None:
        for d in self.data.values():
            os_, kind = guess(d)
            if os_ != d.get("os") or kind != d.get("kind"):
                d["os"], d["kind"] = os_, kind
                self.dirty = True

    def save(self) -> bool:
        self.finish()
        if not self.dirty:
            return False
        d = os.path.dirname(self.path) or "."
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".devices-")
        with os.fdopen(fd, "w") as f:
            json.dump({"version": 1, "saved": int(time.time()), "devices": self.data}, f, indent=0)
        os.chmod(tmp, 0o644)
        os.replace(tmp, self.path)
        self.dirty = False
        return True


def load_oui(path: str = OUI_FILE) -> dict[str, str]:
    out = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                k, _, v = line.rstrip("\n").partition("\t")
                if len(k) == 6 and v:
                    out[k] = v
    except OSError:
        pass
    return out


def private_sender(buf: bytes) -> bool:
    """Is the sender's address private (a home or office network, not a provider's)?"""
    try:
        etype = struct.unpack("!H", buf[12:14])[0]
        if etype == 0x0806 and len(buf) >= 32:
            ip = ipaddress.ip_address(buf[28:32])
        elif etype == 0x0800 and len(buf) >= 30:
            ip = ipaddress.ip_address(buf[26:30])
        elif etype == 0x86DD and len(buf) >= 38:
            ip = ipaddress.ip_address(buf[22:38])
        else:
            return False
    except (ValueError, struct.error):
        return False
    return ip.is_private and not ip.is_unspecified and not ip.is_loopback


def ports() -> dict[str, str]:
    """{"lan": port, "wan": port} from the bridge settings (WSA_SENSE_IFACE: listen on that port only, as LAN)."""
    if os.environ.get("WSA_SENSE_IFACE"):
        return {"lan": os.environ["WSA_SENSE_IFACE"]}
    out = {}
    try:
        with open(BRIDGE_CONF) as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                if k in ("lan", "wan", "lan2", "wan2") and v:   # (2: a second bridge pair)
                    out[k] = v
    except OSError:
        pass
    return out


def lan_port() -> str | None:
    return ports().get("lan")


def own_macs() -> set[str]:
    out = set()
    try:
        for n in os.listdir("/sys/class/net"):
            try:
                with open(f"/sys/class/net/{n}/address") as f:
                    out.add(f.read().strip().lower())
            except OSError:
                pass
    except OSError:
        pass
    return out


def main() -> None:
    devices = Devices()
    devices.own = own_macs()
    print(f"device detector: {len(devices.data)} devices known, {len(devices.oui)} manufacturers", flush=True)
    quiet = False
    while True:
        want = ports()
        if "lan" not in want or not os.path.exists(f"/sys/class/net/{want['lan']}"):
            time.sleep(30)  # bridge not set up yet
            continue
        socks: dict[socket.socket, str] = {}
        try:
            for side, iface in want.items():
                if side != "lan" and not os.path.exists(f"/sys/class/net/{iface}"):
                    continue
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
                socks[sock] = side
                attach_filter(sock)
                sock.bind((iface, 0))
        except OSError as e:
            for s in socks:
                s.close()
            print(f"device detector: cannot listen on {', '.join(want.values())}: {e}", file=sys.stderr, flush=True)
            time.sleep(30)
            continue
        if not quiet:
            print("device detector: listening on " + ", ".join(f"{want[s]} ({s.upper()})" for s in socks.values()), flush=True)
        last_save = time.monotonic()
        failed = None
        while not failed:
            try:
                ready, _, _ = select.select(list(socks), [], [], 5)
            except OSError as e:
                failed = str(e)
                break
            for sock in ready:
                try:
                    buf, addr = sock.recvfrom(2048)
                except OSError as e:
                    failed = str(e)
                    break
                # only what comes in on the port: the side it came from (frames the box sends are not news)
                if addr[2] != socket.PACKET_OUTGOING:
                    devices.frame(buf, int(time.time()), side=socks[sock].rstrip("2"), port=want[socks[sock]])
                quiet = False
            if time.monotonic() - last_save > SAVE_EVERY:
                last_save = time.monotonic()
                try:
                    devices.save()
                except OSError as e:
                    print(f"device detector: cannot save: {e}", file=sys.stderr, flush=True)
                if ports() != want:
                    break  # the bridge changed
        for s in socks:
            s.close()
        if failed:
            # e.g. a port is down (no cable): wait, and say so once rather than on every try
            if not quiet:
                print(f"device detector: {failed} (trying again every 10 s)", file=sys.stderr, flush=True)
            quiet = True
            time.sleep(10)


if __name__ == "__main__":
    main()
