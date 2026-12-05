#!/usr/bin/env python3
"""Long-term history (Reports page) against a running dev server (see tests/test_webui.sh). Usage: test_history.py URL"""
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request

base = sys.argv[1]
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                     urllib.request.ProxyHandler({}))
fails = 0


def call(method, path, body=None, raw=False):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with opener.open(req) as r:
            return r.status, (r.read().decode() if raw else json.load(r))
    except urllib.error.HTTPError as e:
        return e.code, (e.read().decode() if raw else json.load(e))


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


check("needs sign-in", call("GET", "/api/history")[0] == 401)
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, r = call("POST", "/api/history/refresh")
check("reads the logs", st == 200 and r["read"] > 0, r)
check("and not twice", call("POST", "/api/history/refresh")[1]["read"] == 0)
st, r = call("GET", "/api/history?days=7")
t = r["totals"]
check("report totals", st == 200 and t["lookups"] > 0 and t["blocks"] > 0 and t["devices"] > 0 and t["bytes"] > 0, t)
check("top lists", r["sites"] and r["devices"] and r["blocked_sites"] and r["categories"], list(r))
rs = r.get("searches", {})
check("searches counted", rs.get("count", 0) >= 8, rs.get("count"))
check("top searches", {"key": "weather tomorrow", "count": 2, "devices": 1} in rs.get("top", []), rs.get("top"))
check("worrying searches, with names", "i hate my life" in [w["search"] for w in rs.get("worrying", [])]
      and all("name" in w and w["concern_label"] for w in rs.get("worrying", [])), rs.get("worrying"))
check("by day for a week", r["step"] == 86400 and 1 <= len(r["series"]) <= 8, r["series"])
site = r["blocked_sites"][0]["key"]
_, s = call("GET", "/api/history?days=7&site=" + site)
check("filter by site", s["totals"]["lookups"] <= t["lookups"] and {x["key"] for x in s["sites"]} == {site}, s["sites"])
dev = r["devices"][0]["key"]
_, d = call("GET", f"/api/history?days=1&client={dev}")
check("filter by device, by hour for a day", [x["key"] for x in d["devices"]] in ([dev], []) and d["step"] == 3600)
_, b = call("GET", "/api/history?days=7&only=blocked")
check("only blocked", b["totals"]["blocks"] == t["blocks"] and b["totals"]["lookups"] <= t["lookups"])
check("bad filter refused", call("GET", "/api/history?only=everything")[0] == 422)
st, text = call("GET", "/api/history/csv?days=7&only=blocked", raw=True)
lines = text.strip().splitlines()
check("CSV", st == 200 and lines[0].startswith("hour,device,user,site") and len(lines) > 1, lines[:2])
st, rv = call("GET", "/api/review?days=7")
check("review lists blocked sites, no QUIC", st == 200 and rv["sites"] and rv["todo"] > 0
      and all(x["category"] not in ("", "quic") for x in rv["sites"]), rv.get("sites", [])[:2])
x = next((x for x in rv["sites"] if not x["security"]), None)
if x:
    check("review: keep blocked", call("POST", "/api/review/keep", {"site": x["site"]})[0] == 200
          and next(y for y in call("GET", "/api/review?days=7")[1]["sites"] if y["site"] == x["site"])["kept"])
    check("review: undo keep", call("POST", "/api/review/keep", {"site": x["site"], "keep": False})[0] == 200
          and call("POST", "/api/review/keep", {"site": x["site"], "keep": False})[0] == 404)
    st, a = call("POST", "/api/review/allow", {"site": x["site"], "groups": x["groups"]})
    _, p = call("GET", "/api/policy")
    check("review: allow adds it to the group", st == 200 and x["site"] in p["groups"][0].get("allow", []), (st, a))
    y = next(y for y in call("GET", "/api/review?days=7")[1]["sites"] if y["site"] == x["site"])
    check("review: allowed is not left to decide", set(y["allowed"]) == set(y["groups"]), y)
check("review: bad days refused", call("GET", "/api/review?days=0")[0] == 422)
check("keep days", call("PUT", "/api/history/keep", {"days": 90})[1] == {"keep_days": 90}
      and call("GET", "/api/history")[1]["keep_days"] == 90)
check("keep at least a week", call("PUT", "/api/history/keep", {"days": 1})[0] == 422)
sys.exit(1 if fails else 0)
