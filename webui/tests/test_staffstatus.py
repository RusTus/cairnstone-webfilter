#!/usr/bin/env python3
"""The file behind the block page's My status page (see tests/test_webui.sh). Usage: test_staffstatus.py URL TMP"""
import http.cookiejar
import json
import sys
import time
import urllib.request

url, tmp = sys.argv[1:3]
path = tmp + "/requests/staff-status.data"
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def call(method, p, body=None):
    req = urllib.request.Request(url + p, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    with op.open(req) as r:
        return json.load(r)


def read(want, secs=8):
    end = time.time() + secs
    d = {}
    while time.time() < end:
        try:
            d = json.load(open(path))
            if want(d):
                return d
        except (OSError, ValueError):
            pass
        time.sleep(0.3)
    return d


call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
p = call("GET", "/api/policy")
g = p["groups"][0]
d = read(lambda d: g["name"] in d.get("groups", {}))
check("the status file lists each group", g["name"] in d.get("groups", {}), d)
check("...with its blocked categories (security always)", "malware" in d.get("groups", {}).get(g["name"], {}).get("block", []), d)
g["category_actions"] = ["gambling=warn"]
g["block_categories"] = sorted(set(g["block_categories"]) | {"gambling"})
call("PUT", "/api/policy", {"version": p["version"], "groups": p["groups"]})
d = read(lambda d: "gambling" in d["groups"].get(g["name"], {}).get("warn", []))
check("a category set to Warn shows as warned, not blocked", "gambling" in d["groups"][g["name"]]["warn"]
      and "gambling" not in d["groups"][g["name"]]["block"], d.get("groups"))
check("it holds no names or reasons from requests", all(set(r) <= {"site", "t", "status", "until"}
                                                        for v in d.get("requests", {}).values() for r in v), d.get("requests"))
p = call("GET", "/api/policy")
p["groups"][0]["category_actions"] = []
p["groups"][0]["block_categories"] = [c for c in p["groups"][0]["block_categories"] if c != "gambling"]
call("PUT", "/api/policy", {"version": p["version"], "groups": p["groups"]})
sys.exit(1 if fails else 0)
