#!/usr/bin/env python3
"""DNS through a server: a relay (many lookups, few connections of its own) and devices with connections but no
lookups. Against a running dev server (see tests/test_webui.sh). Usage: test_dnsvia.py URL LOG_DIR"""
import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.request

base, logs = sys.argv[1], sys.argv[2]
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
fails = 0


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


check("dns via a server: needs sign-in", call("GET", "/api/dnsvia")[0] == 401)
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
n = int(time.time())
with open(f"{logs}/dns.jsonl", "a") as f:
    for i in range(320):
        f.write(json.dumps({"t": n - i, "client": "192.0.2.250", "server": "198.51.100.53", "group": "Everyone",
                            "name": f"site{i % 40}.example", "type": "A", "action": "pass", "answers": []}) + "\n")
with open(f"{logs}/flows.jsonl", "a") as f:
    for i in range(12):
        f.write(json.dumps({"t": n - i, "client": "192.0.2.251", "server": "203.0.113.9", "port": 443, "proto": "tls",
                            "sni": f"site{i}.example", "action": "pass", "group": "Everyone"}) + "\n")
    for i in range(3):   # too few to say
        f.write(json.dumps({"t": n - i, "client": "192.0.2.252", "server": "203.0.113.9", "port": 443, "proto": "tls",
                            "sni": "x.example", "action": "pass", "group": "Everyone"}) + "\n")
time.sleep(1.2)
st, d = call("GET", "/api/dnsvia")
ips = [x["ip"] for x in d.get("devices", [])]
check("dns via a server: the relay found", st == 200 and "192.0.2.250" in [x["ip"] for x in d["servers"]], d.get("servers"))
check("dns via a server: a device with connections and no lookups", "192.0.2.251" in ips, ips)
check("dns via a server: not with only a few connections", "192.0.2.252" not in ips, ips)
check("dns via a server: the relay is not listed as a device", "192.0.2.250" not in ips, ips)
check("dns via a server: bad hours refused", call("GET", "/api/dnsvia?hours=0")[0] == 422)
sys.exit(1 if fails else 0)
