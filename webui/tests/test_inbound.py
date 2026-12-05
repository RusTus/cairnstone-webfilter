#!/usr/bin/env python3
"""Open to the internet, against a running dev server (see tests/test_webui.sh). Usage: test_inbound.py URL RUNFILE"""
import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.request

base, run = sys.argv[1], sys.argv[2]
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                     urllib.request.ProxyHandler({}))
fails = 0


def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with opener.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def write(rows):
    with open(run, "w") as f:
        json.dump({"open": rows}, f)


check("open to the internet: needs sign-in", call("GET", "/api/inbound")[0] == 401)
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, d = call("GET", "/api/inbound")
check("open to the internet: nothing yet", st == 200 and d["open"] == [] and not d["watching"], d)
n = int(time.time())
write([{"ip": "192.0.2.25", "proto": "tcp", "port": 25, "first": n - 500, "last": n - 10, "count": 40, "sources": ["203.0.113.5"]},
       {"ip": "192.0.2.40", "proto": "tcp", "port": 3389, "first": n - 300, "last": n - 20, "count": 3, "sources": ["198.51.100.7"]}])
_, d = call("GET", "/api/inbound")
o = {(r["ip"], r["port"]): r for r in d["open"]}
check("open to the internet: listed, risky first", d["watching"] and [r["port"] for r in d["open"]] == [3389, 25], d["open"])
check("open to the internet: named services", o[("192.0.2.40", 3389)]["service"] == "Remote Desktop" and o[("192.0.2.40", 3389)]["risky"]
      and o[("192.0.2.25", 25)]["service"] == "Mail (SMTP)" and not o[("192.0.2.25", 25)]["risky"], o)
# the filter keeps counting; then restarts and starts again from 0
write([{"ip": "192.0.2.25", "proto": "tcp", "port": 25, "first": n - 500, "last": n - 5, "count": 50, "sources": ["203.0.113.6"]}])
call("GET", "/api/inbound")
write([{"ip": "192.0.2.25", "proto": "tcp", "port": 25, "first": n - 2, "last": n - 1, "count": 4, "sources": ["203.0.113.6"]}])
_, d = call("GET", "/api/inbound")
m = next(r for r in d["open"] if r["port"] == 25)
check("open to the internet: counts kept across a restart of the filter", m["count"] == 54 and m["first"] == n - 500
      and m["sources"] == ["203.0.113.6", "203.0.113.5"], m)
check("expected", call("POST", "/api/inbound/known", {"ip": "192.0.2.40", "proto": "tcp", "port": 3389, "note": "vendor"})[0] == 200)
_, d = call("GET", "/api/inbound")
check("expected: last, marked", d["open"][-1]["port"] == 3389 and d["open"][-1]["known"]["note"] == "vendor", d["open"])
check("expected: undo", call("POST", "/api/inbound/known", {"ip": "192.0.2.40", "proto": "tcp", "port": 3389, "known": False})[0] == 200
      and call("POST", "/api/inbound/known", {"ip": "192.0.2.40", "proto": "tcp", "port": 3389, "known": False})[0] == 404)
check("expected: bad protocol refused", call("POST", "/api/inbound/known", {"ip": "192.0.2.40", "proto": "icmp", "port": 1})[0] == 422)
sys.exit(1 if fails else 0)
