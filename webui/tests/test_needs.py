#!/usr/bin/env python3
"""What it needed: the names blocked while a site loaded (certain from the filter, likely from Activity timing).
Against a running dev server with the fake filter socket (see tests/test_webui.sh). Usage: test_needs.py URL LOGDIR"""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

base, logdir = sys.argv[1], sys.argv[2]
fails = 0
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))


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


check("needs sign-in", call("GET", "/api/needs?site=landing.example")[0] == 401)
call("POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
now = int(time.time())
pc, other = "192.0.2.77", "192.0.2.78"


def dns(t, client, name, action, cat=None):
    return {"t": t, "client": client, "server": "192.0.2.1", "group": "Everyone", "name": name, "type": "A",
            "action": action, "category": cat, "answers": ["203.0.113.5"]}


with open(os.path.join(logdir, "dns.jsonl"), "a") as f:
    for line in [
        dns(now - 900, pc, "late.tracker-z.example", "block", "ads"),      # before any visit: not counted
        dns(now - 300, pc, "www.landing.example", "pass"),                 # visit 1
        dns(now - 297, pc, "fonts.blocked-cdn.example", "block", "ads"),
        dns(now - 296, pc, "img.landing.example", "block", "ads"),         # its own name: not another site
        dns(now - 296, other, "x.elsewhere.example", "block", "ads"),      # another device
        dns(now - 60, pc, "landing.example", "pass"),                      # visit 2
        dns(now - 58, pc, "fonts.blocked-cdn.example", "block", "ads"),
        dns(now - 55, pc, "api.helper.example", "block", "ads"),           # also certain: listed there only
        dns(now - 30, pc, "much-later.example", "block", "ads"),           # too long after
    ]:
        f.write(json.dumps(line) + "\n")
time.sleep(1.2)
st, d = call("GET", "/api/needs?" + urllib.parse.urlencode({"site": "https://www.Landing.example/offer?x=1", "client": pc}))
check("a whole address is taken as its site", st == 200 and d["site"] == "www.landing.example", (st, d))
check("certain: from the filter", st == 200 and [p["host"] for p in d["certain"]] == ["api.helper.example"]
      and d["certain"][0]["count"] == 3 and d["certain"][0]["category"] == "ads" and d["filter"], d)
hosts = [p["host"] for p in d.get("likely", [])]
check("likely: blocked right after a visit on the device", "fonts.blocked-cdn.example" in hosts, hosts)
f = next((p for p in d.get("likely", []) if p["host"] == "fonts.blocked-cdn.example"), {})
check("...after both visits", f.get("visits") == 2 and d["visits"] == 2 and f.get("category") == "ads", (f, d.get("visits")))
check("...not its own names, other devices, before or long after, or what is certain",
      not {"img.landing.example", "x.elsewhere.example", "late.tracker-z.example", "much-later.example", "api.helper.example"} & set(hosts), hosts)
st, d2 = call("GET", "/api/needs?" + urllib.parse.urlencode({"site": "landing.example", "client": other}))
check("another device opened nothing", st == 200 and d2["likely"] == [] and d2["visits"] == 0, d2)
st, d3 = call("GET", "/api/needs?site=landing.example")
check("no device: all devices", st == 200 and "fonts.blocked-cdn.example" in [p["host"] for p in d3["likely"]], d3)
st, w = call("POST", "/api/needs/which", {"pairs": [[pc, "www.landing.example"], [pc, "plain-zz.example"], [other, "x.elsewhere.example"]]})
check("which: only where something was blocked while it loaded", st == 200 and w["have"] == [f"{pc} www.landing.example"], (st, w))
check("a bad name is refused", call("GET", "/api/needs?site=not%20a%20site")[0] == 422)
check("a bad device address is refused", call("GET", "/api/needs?site=landing.example&client=nope")[0] == 422)
# Don't inspect, and it shows
call("POST", "/api/auth/logout")
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, r = call("POST", "/api/inspection/rejections/exempt", {"site": "fonts.blocked-cdn.example", "reason": "Needed by landing.example"})
check("don't inspect a needed name", st == 200, (st, r))
st, d = call("GET", "/api/needs?" + urllib.parse.urlencode({"site": "landing.example", "client": pc}))
f = next((p for p in d.get("likely", []) if p["host"] == "fonts.blocked-cdn.example"), {})
check("...and it says so", f.get("never_inspect") is True, f)
sys.exit(1 if fails else 0)
