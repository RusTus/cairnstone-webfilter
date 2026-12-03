#!/usr/bin/env python3
"""Sending events to a syslog server / SIEM: stand-in receivers over UDP, TCP and TLS (a certificate the test gives
as the CA: verification stays on), against a running dev server (see tests/test_alerts.sh).
Usage: test_siem.py URL TMP CERT_PEM (key+cert, CN localhost) CA_PEM"""
import http.cookiejar
import json
import socket
import socketserver
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request

base, tmp, srv_pem, ca_pem = sys.argv[1:5]
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
fails = 0
got = {"udp": [], "tcp": [], "tls": []}


def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


class Udp(socketserver.BaseRequestHandler):
    def handle(self):
        got["udp"].append(self.request[0].decode())


class Tcp(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            for ln in self.rfile:
                got[self.server.kind].append(ln.decode().rstrip("\n"))
        except OSError:  # (the refused-certificate check hangs up mid-handshake)
            pass


class TlsServer(socketserver.ThreadingTCPServer):
    def get_request(self):
        s, a = super().get_request()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(srv_pem)
        return ctx.wrap_socket(s, server_side=True), a


servers = {"udp": socketserver.ThreadingUDPServer(("127.0.0.1", 0), Udp),
           "tcp": socketserver.ThreadingTCPServer(("127.0.0.1", 0), Tcp),
           "tls": TlsServer(("127.0.0.1", 0), Tcp)}
for k, s in servers.items():
    s.kind = k
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
port = {k: s.server_address[1] for k, s in servers.items()}
ca = open(ca_pem).read()


def append(name, lines):
    with open(f"{tmp}/logs/{name}", "a") as f:
        for x in lines:
            f.write(json.dumps(x) + "\n")


def wait_for(kind, n, secs=8):
    end = time.time() + secs
    while time.time() < end and len(got[kind]) < n:
        time.sleep(0.2)
    return got[kind]


call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, s = call("GET", "/api/siem")
check("off by default", st == 200 and s["enabled"] is False, s)
check("needs a server", call("PUT", "/api/siem", {"enabled": True, "host": ""})[0] == 422)
check("a bad CA is refused", call("PUT", "/api/siem", {"enabled": True, "host": "localhost", "transport": "tls",
                                                       "ca": "not a cert"})[0] == 422)

# UDP, blocked lookups only, RFC 5424 with JSON
st, s = call("PUT", "/api/siem", {"enabled": True, "host": "127.0.0.1", "port": port["udp"], "transport": "udp",
                                   "dns": "blocked", "flows": "off", "ids": False, "admin": False})
check("saved", st == 200 and s["enabled"], (st, s))
time.sleep(3)  # it starts from the end of the files: old lines are not sent
now = int(time.time())
append("dns.jsonl", [{"t": now, "client": "192.0.2.7", "name": "ok.example", "action": "pass", "group": "Everyone"},
                     {"t": now, "client": "192.0.2.7", "name": "bad.example", "action": "block", "category": "malware",
                      "group": "Everyone"}])
m = wait_for("udp", 1)
check("UDP: the blocked lookup arrives, the allowed one does not",
      len(m) == 1 and "bad.example" in m[0] and "ok.example" not in m[0], m)
if m:
    head, _, body = m[0].partition(" - dns - ")
    check("RFC 5424 header, local0 warning", head.startswith("<132>1 ") and " web-filter" in head, head)
    check("the event as JSON", json.loads(body).get("category") == "malware" and json.loads(body)["source"] == "dns", body)
check("old lines were not sent", not any("free-movies" in x for x in m), m[:2])

# TCP, CEF, all lookups and the admin log
call("PUT", "/api/siem", {"enabled": True, "host": "127.0.0.1", "port": port["tcp"], "transport": "tcp", "format": "cef",
                          "dns": "all", "flows": "off", "ids": False, "admin": True})
time.sleep(3)
append("dns.jsonl", [{"t": now, "client": "192.0.2.8", "name": "a|b=c.example", "action": "pass", "group": "Everyone"}])
call("POST", "/api/auth/login", {"username": "admin", "password": "wrong"})
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
m = wait_for("tcp", 3)
dns = [x for x in m if "CEF:0|Cynthology|Web filter|1|dns-pass|" in x]
check("TCP: CEF lookup", dns and "dhost=a|b\\=c.example" in dns[0] and "src=192.0.2.8" in dns[0], m)
check("TCP: the failed sign-in, as a warning", any(x.startswith("<132>") and "admin-sign-in" in x and "suser=admin" in x
                                                     for x in m), m)

# TLS with the CA given (only that CA is trusted), connections and intrusion alerts
call("PUT", "/api/siem", {"enabled": True, "host": "localhost", "port": port["tls"], "transport": "tls", "ca": ca,
                          "dns": "off", "flows": "blocked", "ids": True, "admin": False})
time.sleep(3)
append("flows.jsonl", [{"t": now, "client": "192.0.2.9", "server": "203.0.113.9", "port": 443, "proto": "tls",
                        "sni": "phish.example", "action": "block", "category": "phishing"}])
import os
os.makedirs(f"{tmp}/ids", exist_ok=True)
with open(f"{tmp}/ids/eve.json", "a") as f:
    f.write(json.dumps({"timestamp": "x", "event_type": "flow"}) + "\n")
m = wait_for("tls", 1)
with open(f"{tmp}/ids/eve.json", "a") as f:
    f.write(json.dumps({"timestamp": "x", "event_type": "flow"}) + "\n")
    f.write(json.dumps({"event_type": "alert", "src_ip": "192.0.2.9", "dest_ip": "203.0.113.9",
                        "alert": {"signature": "ET TEST", "signature_id": 99, "severity": 1}}) + "\n")
m = wait_for("tls", 2)
check("TLS: the blocked connection arrives", any("phish.example" in x and " - flows - " in x for x in m), m)
check("TLS: intrusion alerts only (not flow records)", sum(" - ids - " in x for x in m) == 1
      and any("ET TEST" in x for x in m), m)
st, r = call("POST", "/api/siem/test")
check("test message", st == 200 and wait_for("tls", 3) and "Test message" in got["tls"][-1], (st, r, got["tls"][-1:]))

# a server certificate that is not trusted is refused
call("PUT", "/api/siem", {"enabled": True, "host": "localhost", "port": port["tls"], "transport": "tls", "ca": "",
                          "dns": "off", "flows": "blocked", "ids": False, "admin": False})
st, r = call("POST", "/api/siem/test")
check("untrusted certificate refused", st == 502 and "certificate" in r["detail"].lower(), (st, r))
st, s = call("GET", "/api/siem")
check("status reported", s["status"]["sent"] >= 4, s["status"])
call("PUT", "/api/siem", {"enabled": False, "host": "localhost"})
sys.exit(1 if fails else 0)
