#!/usr/bin/env python3
"""Tests for the device detector: built packets for each protocol, and the kernel filter on the loopback port.
Made-up devices: MACs from the IANA documentation range 00:00:5e:00:53:xx, addresses from 192.0.2.0/24."""
import os
import socket
import struct
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(__file__))
import wsasense as ws  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def mac(b: str) -> bytes:
    return bytes(int(x, 16) for x in b.split(":"))


def ip_sum(h: bytes) -> int:
    s = sum(struct.unpack("!10H", h))
    s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def frame(src: str, src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes, dst="ff:ff:ff:ff:ff:ff") -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, socket.inet_aton(src_ip),
                     socket.inet_aton(dst_ip))
    ip = ip[:10] + struct.pack("!H", ip_sum(ip)) + ip[12:]
    return mac(dst) + mac(src) + b"\x08\x00" + ip + udp


def opt(code, val: bytes) -> bytes:
    return bytes([code, len(val)]) + val


def dhcp(op: int, chaddr: str, msg_type: int, opts: bytes = b"", yiaddr="0.0.0.0") -> bytes:
    b = bytearray(240)
    b[0], b[1], b[2] = op, 1, 6
    b[16:20] = socket.inet_aton(yiaddr)
    b[28:34] = mac(chaddr)
    b[236:240] = b"\x63\x82\x53\x63"
    return bytes(b) + opt(53, bytes([msg_type])) + opts + b"\xff"


def dns_wire(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\x00"


def rr(name: str, rtype: int, rdata: bytes) -> bytes:
    return dns_wire(name) + struct.pack("!HHIH", rtype, 0x8001, 120, len(rdata)) + rdata


def nb_encode(name: str, suffix: int) -> bytes:
    raw = name.upper().ljust(15)[:15].encode() + bytes([suffix])
    return bytes([32]) + b"".join(bytes([65 + (c >> 4), 65 + (c & 0xF)]) for c in raw) + b"\x00"


PC, MAC_, ROKU, PHONE = "00:00:5e:00:53:10", "00:00:5e:00:53:20", "00:00:5e:00:53:30", "02:00:5e:00:53:40"
now = int(time.time())
with tempfile.TemporaryDirectory() as tmp:
    devs = ws.Devices(os.path.join(tmp, "devices.json"), oui={"00005E": "Example Maker Inc."})

    # Windows PC: DHCP request (name, vendor, option list), the server's ACK, a NetBIOS registration
    prl = bytes([1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252])
    req = dhcp(1, PC, 3, opt(12, b"ACCT-PC-07") + opt(60, b"MSFT 5.0") + opt(55, prl)
               + opt(81, b"\x00\x00\x00ACCT-PC-07.corp.example"))
    devs.frame(frame(PC, "0.0.0.0", "255.255.255.255", 68, 67, req), now)
    devs.frame(frame("00:00:5e:00:53:01", "192.0.2.1", "192.0.2.50", 67, 68,
                     dhcp(2, PC, 5, yiaddr="192.0.2.50"), dst=PC), now)
    nb = struct.pack("!6H", 0x1234, 0x2910, 1, 0, 0, 1) + nb_encode("ACCT-PC-07", 0x00) + b"\x00\x20\x00\x01"
    devs.frame(frame(PC, "192.0.2.50", "192.0.2.255", 137, 137, nb), now)
    nb2 = struct.pack("!6H", 0x1235, 0x2910, 1, 0, 0, 1) + nb_encode("CORP", 0x1E) + b"\x00\x20\x00\x01"
    devs.frame(frame(PC, "192.0.2.50", "192.0.2.255", 137, 137, nb2), now)

    # Mac: mDNS announcement (AirPlay instance, host name, address, model)
    inst = "Rob's MacBook._airplay._tcp.local"
    ans = [rr("_airplay._tcp.local", 12, dns_wire(inst)),
           rr(inst, 33, struct.pack("!HHH", 0, 0, 7000) + dns_wire("Robs-MacBook-Pro.local")),
           rr("Robs-MacBook-Pro.local", 1, socket.inet_aton("192.0.2.60")),
           rr("Robs-MacBook-Pro._device-info._tcp.local", 16, b"\x14model=MacBookPro18,1")]
    mdns = struct.pack("!6H", 0, 0x8400, 0, len(ans), 0, 0) + b"".join(ans)
    devs.frame(frame(MAC_, "192.0.2.60", "224.0.0.251", 5353, 5353, mdns, dst="01:00:5e:00:00:fb"), now)

    # Roku: SSDP NOTIFY
    ssdp = (b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nSERVER: Roku/9.4.0 UPnP/1.0 Roku/9.4.0\r\n"
            b"NT: roku:ecp\r\nNTS: ssdp:alive\r\n\r\n")
    devs.frame(frame(ROKU, "192.0.2.70", "239.255.255.250", 1900, 1900, ssdp, dst="01:00:5e:7f:ff:fa"), now)

    # Phone with a private (randomized) address: Android DHCP, then ARP
    devs.frame(frame(PHONE, "0.0.0.0", "255.255.255.255", 68, 67,
                     dhcp(1, PHONE, 1, opt(12, b"Galaxy-S23") + opt(60, b"android-dhcp-14"))), now)
    arp = (mac("ff:ff:ff:ff:ff:ff") + mac(PHONE) + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
           + mac(PHONE) + socket.inet_aton("192.0.2.80") + b"\x00" * 6 + socket.inet_aton("192.0.2.1"))
    devs.frame(arp, now)

    # Linux desktop: PXE firmware asks first, then the system; Avahi workstation name carries the MAC
    LNX = "00:00:5e:00:53:50"
    devs.frame(frame(LNX, "0.0.0.0", "255.255.255.255", 68, 67,
                     dhcp(1, LNX, 1, opt(60, b"PXEClient:Arch:00000:UNDI:002001"))), now)
    devs.frame(frame(LNX, "0.0.0.0", "255.255.255.255", 68, 67, dhcp(1, LNX, 3, opt(12, b"ubuntu"))), now)
    inst = "ubuntu [00:00:5e:00:53:50]._workstation._tcp.local"
    ws_ans = [rr("_workstation._tcp.local", 12, dns_wire(inst)),
              rr(inst, 33, struct.pack("!HHH", 0, 0, 9) + dns_wire("ubuntu.local"))]
    devs.frame(frame(LNX, "192.0.2.90", "224.0.0.251", 5353, 5353,
                     struct.pack("!6H", 0, 0x8400, 0, len(ws_ans), 0, 0) + b"".join(ws_ans)), now)

    # garbage must not raise
    for junk in (b"", b"\x00" * 13, frame(PC, "192.0.2.50", "192.0.2.255", 5353, 5353, b"\xff" * 40),
                 frame(PC, "192.0.2.50", "192.0.2.255", 68, 67, b"\x01" * 300)):
        devs.frame(junk, now)

    devs.save()
    d = ws.Devices(os.path.join(tmp, "devices.json"), oui={}).data
    pc, mc, rk, ph = d.get(PC, {}), d.get(MAC_, {}), d.get(ROKU, {}), d.get(PHONE, {})
    check("DHCP name", "ACCT-PC-07" in pc.get("names", {}), pc)
    check("DHCP vendor and option list", pc.get("dhcp_vendor") == "MSFT 5.0" and pc.get("dhcp_prl", "").startswith("1,3,6"))
    check("address from the DHCP ACK", "192.0.2.50" in pc.get("ips", {}), pc.get("ips"))
    check("NetBIOS name and workgroup", "NetBIOS" in pc["names"].get("ACCT-PC-07", []) and pc.get("workgroup") == "CORP", pc)
    check("Windows recognised", pc.get("os") == "Windows" and pc.get("kind") == "Computer", (pc.get("os"), pc.get("kind")))
    check("maker from the MAC", pc.get("maker") == "Example Maker Inc.", pc.get("maker"))
    check("mDNS names", {"Rob's MacBook", "Robs-MacBook-Pro"} <= set(mc.get("names", {})), mc.get("names"))
    check("mDNS model and service", mc.get("mdns_txt", {}).get("model") == "MacBookPro18,1" and "airplay" in mc.get("services", []), mc)
    check("Mac recognised", mc.get("os") == "macOS" and mc.get("kind") == "Computer", (mc.get("os"), mc.get("kind")))
    check("SSDP product", rk.get("os") == "Roku" and rk.get("kind") == "TV / media", rk)
    check("Android recognised", ph.get("os") == "Android 14" and "Galaxy-S23" in ph.get("names", {}), ph)
    check("private address noted, no maker", ph.get("private_mac") and "maker" not in ph, ph)
    lx = d.get("00:00:5e:00:53:50", {})
    check("MAC suffix removed from Linux names", list(lx.get("names", {})) == ["ubuntu"], lx.get("names"))
    check("network-boot tag kept apart", "dhcp_vendor" not in lx and lx.get("pxe", "").startswith("PXEClient"), lx)
    check("Linux desktop recognised", lx.get("os") == "Linux" and lx.get("kind") == "Computer", lx)
    check("address from ARP", "192.0.2.80" in ph.get("ips", {}), ph.get("ips"))

    # which side of the filter: the port a frame came in on
    check("LAN side by default", pc.get("side") == "lan", pc.get("side"))
    check("a DHCP answer does not move the client", devs.data[PC].get("side") == "lan")
    RTR, NEW = "00:00:5e:00:53:01", "00:00:5e:00:53:60"
    devs.frame(frame(NEW, "192.0.2.99", "192.0.2.255", 137, 137, nb.replace(nb_encode("ACCT-PC-07", 0x00), nb_encode("SWITCH-CAM", 0x00))),
               now, side="wan")
    check("heard from outside: WAN side", devs.data[NEW].get("side") == "wan", devs.data[NEW])
    devs.frame(frame(NEW, "192.0.2.99", "192.0.2.255", 137, 137, nb), now, side="lan", port="eth1")
    check("moved inside: LAN side, and the port is kept", devs.data[NEW].get("side") == "lan" and devs.data[NEW].get("port") == "eth1")
    devs.own = {PC}
    devs.frame(frame(PC, "10.0.0.50", "10.0.0.255", 137, 137, nb), now, side="wan")
    check("the box itself gets no new side", devs.data[PC].get("side") == "lan")
    ISP = "00:00:5e:00:53:70"
    devs.frame(frame(ISP, "100.64.0.9", "100.64.0.255", 137, 137, nb), now, side="wan")
    check("a provider's network on the WAN port is not listed", ISP not in devs.data)

    # an address moves to the device that has it now
    devs.frame(arp.replace(mac(PHONE), mac(ROKU)), now + 100)
    check("address moves between devices", "192.0.2.80" in devs.data[ROKU]["ips"] and "192.0.2.80" not in devs.data[PHONE]["ips"])
    check("nothing new: no write", devs.save() is True and devs.save() is False)

# the kernel filter: on the loopback port, only the listed UDP ports get through
try:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
except PermissionError:
    print("skip kernel filter test (needs root)")
else:
    ws.attach_filter(s)
    s.bind(("lo", 0))
    s.settimeout(0.5)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for port in (9999, 5353, 1234, 137):
        u.sendto(b"x" * 20, ("127.0.0.1", port))
    got = []
    while True:
        try:
            b = s.recv(2048)
        except socket.timeout:
            break
        if b[12:14] == b"\x08\x00" and b[23] == 17:
            got.append(struct.unpack("!H", b[36:38])[0])
    check("kernel filter passes only device announcements", sorted(set(got)) == [137, 5353], got)

sys.exit(1 if fails else 0)
