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
        dns(now - 59, pc, "maps.fine-helper.example", "pass"),             # let through
        dns(now - 58, pc, "fonts.blocked-cdn.example", "block", "ads"),
        dns(now - 55, pc, "api.helper.example", "block", "ads"),           # also certain: listed there only
        dns(now - 30, pc, "much-later.example", "block", "ads"),           # too long after
        dns(now - 600, pc, "solo-zz.example", "pass"),                     # a site that called nothing else
        dns(now - 500, pc, "solo-zz.example", "pass"),
    ]:
        f.write(json.dumps(line) + "\n")
time.sleep(1.2)
st, d = call("GET", "/api/needs?" + urllib.parse.urlencode({"site": "https://www.Landing.example/offer?x=1", "client": pc}))
check("a whole address is taken as its site", st == 200 and d["site"] == "www.landing.example", (st, d))
sure = {p["host"]: p for p in d.get("certain", [])}
check("certain: from the filter, blocked and let through", st == 200 and set(sure) == {"api.helper.example", "cdn.ok-helper.example"}
      and sure["api.helper.example"]["blocked"] == 3 and sure["cdn.ok-helper.example"]["blocked"] == 0
      and sure["api.helper.example"]["category"] == "ads" and d["filter"], d)
near = {p["host"]: p for p in d.get("likely", [])}
check("likely: what the device reached right after a visit", {"fonts.blocked-cdn.example", "maps.fine-helper.example"} <= set(near), near)
f = near.get("fonts.blocked-cdn.example", {})
check("...after both visits, blocked both times", f.get("visits") == 2 and f.get("blocked") == 2 and d["visits"] == 2
      and f.get("category") == "ads", (f, d.get("visits")))
check("...let through: not blocked", near.get("maps.fine-helper.example", {}).get("blocked") == 0, near)
check("...not its own names, other devices, before or long after, or what is certain",
      not {"img.landing.example", "x.elsewhere.example", "late.tracker-z.example", "much-later.example", "api.helper.example"} & set(near), near)
tl = [(r["host"], r["action"], r["own"]) for r in d.get("timeline", [])]
check("timeline: the last visit in order, with each result", tl == [
    ("landing.example", "pass", True), ("maps.fine-helper.example", "pass", False),
    ("fonts.blocked-cdn.example", "block", False), ("api.helper.example", "block", False)], tl)
check("...marks what its pages asked for", [r["asked"] for r in d.get("timeline", [])] == [False, False, False, True], d.get("timeline"))
check("...and says what decides each today", all(isinstance(d["why"].get(h), str) and d["why"][h] for h, _, _ in tl), d.get("why"))
st, d2 = call("GET", "/api/needs?" + urllib.parse.urlencode({"site": "landing.example", "client": other}))
check("another device opened nothing", st == 200 and d2["likely"] == [] and d2["visits"] == 0 and d2["timeline"] == [], d2)
st, d3 = call("GET", "/api/needs?site=landing.example")
check("no device: all devices, no timeline", st == 200 and "fonts.blocked-cdn.example" in [p["host"] for p in d3["likely"]]
      and d3["timeline"] == [] and d3["why"] == {}, d3)
st, w = call("POST", "/api/needs/which", {"pairs": [[pc, "www.landing.example"], [pc, "solo-zz.example"], [other, "x.elsewhere.example"]]})
check("which: only sites that called another site", st == 200 and w["have"] == [f"{pc} www.landing.example"], (st, w))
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
check("the site itself: not yet on Don't inspect", d.get("never_inspect") is False and "inspecting" in d, d.get("never_inspect"))
st, r = call("POST", "/api/inspection/rejections/exempt", {"site": "landing.example", "reason": "The site itself resets"})
st, d = call("GET", "/api/needs?" + urllib.parse.urlencode({"site": "landing.example", "client": pc}))
check("...after Don't inspect the site itself: says so, no button", d.get("never_inspect") is True and d.get("inspecting") is False, d)
sys.exit(1 if fails else 0)
