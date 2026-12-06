#!/usr/bin/env python3
"""Review the Always allow list (see tests/test_webui.sh). Usage: test_allowreview.py URL TMP"""
import http.cookiejar
import json
import sqlite3
import sys
import time
import tomllib
import urllib.error
import urllib.request

url, tmp = sys.argv[1:3]
filt = tmp + "/filter.toml"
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


call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
group = call("GET", "/api/policy")[1]["groups"][0]["name"]
for site in ("used.example", "never.example", "x.malware-1.example"):
    call("POST", "/api/review/allow", {"site": site, "groups": [group]})
hour = int(time.time()) // 3600 * 3600 - 86400
db = sqlite3.connect(tmp + "/state/history.db")
db.execute("INSERT OR REPLACE INTO hourly (hour, client, site, lookups) VALUES (?, '192.0.2.10', 'used.example', 42)", (hour,))
db.commit()
db.close()

st, r = call("GET", "/api/allow-review?group=" + urllib.request.quote(group))
by = {x["entry"]: x for x in r.get("entries", [])}
check("the review lists the group's entries", st == 200 and {"used.example", "never.example", "x.malware-1.example"} <= set(by), r)
check("a used site counts its lookups", by.get("used.example", {}).get("lookups") == 42 and not by["used.example"]["unused"], by.get("used.example"))
check("...and its last hour", by.get("used.example", {}).get("last") == hour)
check("an unused site is flagged", by.get("never.example", {}).get("unused") is True)
check("a site under a malware domain is flagged", by.get("x.malware-1.example", {}).get("danger") == "malware", by.get("x.malware-1.example"))
check("...a clean one is not", by.get("used.example", {}).get("danger") is None)
check("an unknown group is a 404", call("GET", "/api/allow-review?group=nope")[0] == 404)

st, r = call("POST", "/api/allow-review/remove", {"group": group, "entries": ["never.example", "x.malware-1.example"]})
check("taking the ticked off", st == 200 and r.get("removed") == 2, (st, r))
al = allow_list(group)
check("...they are gone, the others stay", "never.example" not in al and "x.malware-1.example" not in al and "used.example" in al, al)
check("nothing to remove is a 404", call("POST", "/api/allow-review/remove", {"group": group, "entries": ["never.example"]})[0] == 404)
log = open(tmp + "/logs/admin.jsonl").read()
check("the change is in the admin log", "never.example" in log)
call("POST", "/api/allow-review/remove", {"group": group, "entries": ["used.example"]})
sys.exit(1 if fails else 0)
