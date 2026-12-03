#!/usr/bin/env python3
"""Tests for device identification: a fake device on the loopback address answers each question."""
import http.server
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))
import wsaidentify as wi  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def udp_server(handler):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))

    def loop():
        while True:
            try:
                data, src = s.recvfrom(65535)
            except OSError:
                return
            r = handler(data)
            if r:
                s.sendto(r, src)
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def nb_entry(name, suffix, group=False):
    return name.ljust(15)[:15].encode() + bytes([suffix]) + struct.pack("!H", 0x8400 if group else 0x0400)


def nbns(q):
    entries = [nb_entry("ACCT-PC-07", 0x00), nb_entry("CORP", 0x00, True), nb_entry("ACCT-PC-07", 0x20)]
    rdata = bytes([len(entries)]) + b"".join(entries) + b"\x00" * 6 + b"\x00" * 40
    return q[:2] + b"\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00" + q[12:46] + b"\x00\x21\x00\x01" + \
        struct.pack("!IH", 0, len(rdata)) + rdata


def wire(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\x00"


def mdns(q):
    ans = [(wire("1.0.0.127.in-addr.arpa"), wire("acct-pc-07.local")),
           (wire("_services._dns-sd._udp.local"), wire("_ipp._tcp.local"))]
    body = b"".join(n + struct.pack("!HHIH", 12, 1, 120, len(r)) + r for n, r in ans)
    return q[:2] + b"\x84\x00" + struct.pack("!4H", 0, len(ans), 0, 0) + body


class Desc(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (b'<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
                b'<deviceType>urn:schemas-upnp-org:device:Printer:1</deviceType><friendlyName>Office Printer</friendlyName>'
                b'<manufacturer>Example Maker</manufacturer><modelName>LaserJet Example</modelName>'
                b'<modelNumber>M404</modelNumber></device></root>')
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


httpd = http.server.HTTPServer(("127.0.0.1", 0), Desc)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
HTTP_PORT = httpd.server_address[1]


def ssdp(q):
    if not q.startswith(b"M-SEARCH"):
        return None
    return (f"HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:{HTTP_PORT}/desc.xml\r\nSERVER: Linux UPnP/1.0 Test/1\r\n"
            "ST: upnp:rootdevice\r\n\r\n").encode()


def snmp(q):
    # answer with the request id copied from the request
    _, msg, _ = wi._read_tlv(q, 0)
    _, _, p = wi._read_tlv(msg, 0)
    _, _, p = wi._read_tlv(msg, p)
    _, pdu, _ = wi._read_tlv(msg, p)
    _, rid, _ = wi._read_tlv(pdu, 0)
    T = wi._tlv
    binds = T(0x30, T(0x06, wi.SYS_DESCR) + T(0x04, b"HP ETHERNET MULTI-ENVIRONMENT,JETDIRECT")) + \
        T(0x30, T(0x06, wi.SYS_NAME) + T(0x04, b"NPI1A2B3C"))
    resp = T(0xA2, T(0x02, rid) + T(0x02, b"\x00") + T(0x02, b"\x00") + T(0x30, binds))
    return T(0x30, T(0x02, b"\x01") + T(0x04, b"public") + resp)


def ntlm_challenge():
    def av(i, s):
        b = s.encode("utf-16-le")
        return struct.pack("<HH", i, len(b)) + b
    info = av(2, "CORP") + av(1, "ACCT-PC-07") + av(4, "corp.example") + av(3, "acct-pc-07.corp.example") + b"\x00\x00\x00\x00"
    head = b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", 0, 0, 56) + struct.pack("<I", wi.NTLM_FLAGS) + \
        b"\x11" * 8 + b"\x00" * 8 + struct.pack("<HHI", len(info), len(info), 56) + bytes([10, 0]) + \
        struct.pack("<H", 22631) + b"\x00\x00\x00\x0f"
    return head + info


def smb_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            with c:
                try:
                    wi._recv_smb(c)
                    c.sendall(wi._smb2(0, 0, b"\x41\x00" + b"\x00" * 64))
                    wi._recv_smb(c)
                    # a real server wraps it in SPNEGO; the parser looks for the NTLM message anywhere
                    c.sendall(wi._smb2(1, 1, b"\x09\x00\x00\x00\x48\x00" + struct.pack("<H", 200) + b"\xa1\x81" + ntlm_challenge()))
                except OSError:
                    pass
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


wi.PORTS.update(nbns=udp_server(nbns), mdns=udp_server(mdns), ssdp=udp_server(ssdp), snmp=udp_server(snmp),
                smb=smb_server())
wi.TIMEOUT = 1.0

check("only private addresses are asked", wi.allowed("192.168.1.5") and wi.allowed("fe80::1") and wi.allowed("10.0.0.1")
      and not wi.allowed("8.8.8.8") and not wi.allowed("224.0.0.251") and not wi.allowed("nonsense"))
check("nothing sent to a public address", wi.identify("8.8.8.8") == {})

r = wi.identify("127.0.0.1")
check("NetBIOS name and domain", r.get("netbios") == {"name": "ACCT-PC-07", "domain": "CORP"}, r.get("netbios"))
check("mDNS host name and services", r.get("mdns") == {"name": "acct-pc-07", "services": ["ipp"]}, r.get("mdns"))
u = r.get("upnp", {})
check("UPnP description", u.get("friendlyName") == "Office Printer" and u.get("modelName") == "LaserJet Example"
      and u.get("manufacturer") == "Example Maker" and u.get("server", "").startswith("Linux"), u)
check("SNMP name and description", r.get("snmp") == {"descr": "HP ETHERNET MULTI-ENVIRONMENT,JETDIRECT", "name": "NPI1A2B3C"},
      r.get("snmp"))
s = r.get("smb", {})
check("SMB: Windows version, computer and domain", s.get("os") == "Windows 11" and s.get("version") == "10.0.22631"
      and s.get("computer") == "ACCT-PC-07" and s.get("dns_domain") == "corp.example", s)

# a description on another address is never fetched
check("UPnP: no fetch from another address", wi.parse_upnp_xml(b'<!DOCTYPE x [<!ENTITY a "b">]><root/>') == {})
check("Windows names", wi.windows_name(10, 0, 19045) == "Windows 10" and wi.windows_name(6, 1, 7601) == "Windows 7")
check("garbage does not raise", wi.parse_nbstat(b"\x00" * 60) is None and wi.parse_snmp(b"\x30\x03\x02\x01") is None
      and wi.parse_ntlm_challenge(b"NTLMSSP\x00\x02\x00\x00\x00") is None and wi.parse_mdns_answer(b"\xff" * 30) is None)

# the service loop: off by default, "Identify again" works anyway, then automatic when turned on
with tempfile.TemporaryDirectory() as tmp:
    now = int(time.time())
    wi.SENSE_STATE = os.path.join(tmp, "devices.json")
    wi.RESULTS = os.path.join(tmp, "identify.json")
    wi.CONF = os.path.join(tmp, "identify.conf")
    wi.AGAIN = os.path.join(tmp, "identify-again")
    with open(wi.SENSE_STATE, "w") as f:
        json.dump({"devices": {"00:00:5e:00:53:10": {"ips": {"127.0.0.1": now - 60}},
                               "00:00:5e:00:53:11": {"ips": {"127.0.0.2": now - 3 * 3600}},
                               "00:00:5e:00:53:12": {"ips": {"1.1.1.1": now}}}}, f)
    results: dict = {}
    check("off by default: nobody asked", wi.run_once(results, now, sleep=lambda s: None) == 0 and not results)
    with open(wi.AGAIN, "w") as f:
        f.write(f"00:00:5e:00:53:10 {now}\n")
    n = wi.run_once(results, now, sleep=lambda s: None)
    check("Identify again works while off", n == 1 and results["00:00:5e:00:53:10"]["found"], results)
    check("and only once", wi.run_once(results, now, sleep=lambda s: None) == 0)
    with open(wi.CONF, "w") as f:
        f.write("enabled=yes\n")
    n = wi.run_once(results, now, sleep=lambda s: None)
    check("on: devices away or on public addresses are not asked", n == 0, list(results))
    with open(wi.RESULTS) as f:
        check("results saved", "00:00:5e:00:53:10" in json.load(f)["devices"])

sys.exit(1 if fails else 0)
