#!/usr/bin/env python3
"""Getting started checklist API, against a running dev server (see tests/test_webui.sh). Usage: test_setup.py URL"""
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request

base = sys.argv[1]
fails = 0


def session():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                       urllib.request.ProxyHandler({}))


def call(op, method, path, body=None):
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


ad = session()
call(ad, "POST", "/api/auth/login", {"username": "admin", "password": "admin"})
check("not finished after installing", call(ad, "GET", "/api/auth/me")[1].get("setup_done") is False)
st, s = call(ad, "GET", "/api/setup")
check("checklist state", st == 200 and set(s) >= {"bridge", "lists", "blocked", "mode", "alerts", "twostep", "backup"}
      and s["recommended"] == ["malware", "phishing", "cryptojacking"] and s["group"], s)
check("bridge from the box's settings", s["bridge"]["wan"] == "wan0" and s["bridge"]["lan"] == "lan0", s["bridge"])
check("a downloaded backup counts", s["backup"] is True, s)  # the backup test downloaded one earlier
hd = session()
call(hd, "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
check("help desk cannot finish it", call(hd, "PUT", "/api/setup", {"done": True})[0] == 403)
st, r = call(ad, "PUT", "/api/setup", {"done": True})
check("finish", st == 200 and call(ad, "GET", "/api/auth/me")[1].get("setup_done") is True, (st, r))
check("finished", call(ad, "GET", "/api/setup")[1]["done"] is True)
sys.exit(1 if fails else 0)
