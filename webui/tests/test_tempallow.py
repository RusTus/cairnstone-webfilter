#!/usr/bin/env python3
"""Allow for a while (see tests/test_webui.sh). Usage: test_tempallow.py URL TMP"""
import datetime
import http.cookiejar
import json
import sys
import time
import tomllib
import urllib.error
import urllib.request

url, tmp = sys.argv[1:3]
filt, state = tmp + "/filter.toml", tmp + "/state/allow-temp.json"
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
fails = 0


def call(method, path, body=None):
    req = urllib.request.Request(url + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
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


def allow_list(group):
    return next(g for g in tomllib.load(open(filt, "rb"))["group"] if g["name"] == group).get("allow", [])


def wait_gone(group, site, secs=8):
    end = time.time() + secs
    while time.time() < end:
        if site not in allow_list(group):
            return True
        time.sleep(0.3)
    return False


sys.path.insert(0, "webui")
from wsaweb import tempallow  # noqa: E402

now = datetime.datetime(2026, 3, 4, 15, 20).timestamp()
check("until the end of today is midnight", tempallow.until_of("today", now) == datetime.datetime(2026, 3, 5).timestamp())
check("1 hour and 1 week", tempallow.until_of("1h", now) == now + 3600 and tempallow.until_of("week", now) == now + 604800)
check("for good", tempallow.until_of("", now) == 0)

call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
group = call("GET", "/api/policy")[1]["groups"][0]["name"]
check("a bad length is refused", call("POST", "/api/review/allow", {"site": "a.example", "groups": [group], "span": "year"})[0] == 422)
check("...and nothing was allowed", "a.example" not in allow_list(group))
st, r = call("POST", "/api/review/allow", {"site": "short.example", "groups": [group], "span": "1h"})
check("allow for 1 hour", st == 200 and 3500 < r["until"] - time.time() <= 3600 and "short.example" in allow_list(group), r)
st, t = call("GET", "/api/allow-temp")
check("...listed as for a while", st == 200 and [(x["group"], x["site"]) for x in t["items"]] == [(group, "short.example")], t)

d = json.load(open(state))
d[0]["until"] = int(time.time()) - 1
json.dump(d, open(state, "w"))
check("when the time runs out it comes off by itself", wait_gone(group, "short.example"))
check("...and off the for-a-while list", call("GET", "/api/allow-temp")[1]["items"] == [])

call("POST", "/api/review/allow", {"site": "keep.example", "groups": [group], "span": ""})
st, r = call("POST", "/api/review/allow", {"site": "keep.example", "groups": [group], "span": "1h"})
check("already allowed for good: stays for good", st == 200 and r["already"] == [group] and r["until"] == 0, r)
check("...no timer", call("GET", "/api/allow-temp")[1]["items"] == [])

call("POST", "/api/review/allow", {"site": "later.example", "groups": [group], "span": "week"})
call("POST", "/api/review/allow", {"site": "later.example", "groups": [group], "span": ""})
check("allowing for good later forgets the timer", call("GET", "/api/allow-temp")[1]["items"] == [])

call("POST", "/api/review/allow", {"site": "end.example", "groups": [group], "span": "today"})
call("POST", "/api/review/allow", {"site": "kept.example", "groups": [group], "span": "today"})
check("End now: unknown site is refused", call("POST", "/api/allow-temp", {"group": group, "site": "x.example", "action": "end"})[0] == 404)
st, _ = call("POST", "/api/allow-temp", {"group": group, "site": "end.example", "action": "end"})
check("End now takes it off", st == 200 and "end.example" not in allow_list(group))
st, _ = call("POST", "/api/allow-temp", {"group": group, "site": "kept.example", "action": "keep"})
check("Keep for good keeps it, without a timer", st == 200 and "kept.example" in allow_list(group)
      and call("GET", "/api/allow-temp")[1]["items"] == [])

d = [{"group": group, "site": "gone.example", "until": int(time.time()) - 1, "user": "admin", "t": 0}]
json.dump(d, open(state, "w"))
time.sleep(2.5)
check("taken off by hand meanwhile: nothing happens", call("GET", "/api/allow-temp")[1]["items"] == [])

print("tempallow:", "FAILED" if fails else "ok")
sys.exit(1 if fails else 0)
