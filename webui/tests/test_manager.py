#!/usr/bin/env python3
"""Monthly summary for managers, after test_alerts.py set up the stand-in mail server (see tests/test_alerts.sh).
Usage: test_manager.py URL TMP"""
import datetime
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

base, tmp = sys.argv[1], sys.argv[2]
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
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


sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("WSA_STATE_DIR", tmp + "/unit-state")
from wsaweb import manager  # noqa: E402
d = {"day": 3, "hour": 8}
check("due: this month's when past", manager.due(d, datetime.datetime(2026, 3, 10).timestamp())
      == datetime.datetime(2026, 3, 3, 8).timestamp())
check("due: last month's before the day", manager.due(d, datetime.datetime(2026, 3, 2).timestamp())
      == datetime.datetime(2026, 2, 3, 8).timestamp())
check("due: over new year", manager.due(d, datetime.datetime(2026, 1, 2).timestamp())
      == datetime.datetime(2025, 12, 3, 8).timestamp())
s, e, name = manager.month_of(datetime.datetime(2026, 3, 3, 8).timestamp())
check("the month before", (s, e, name) == (int(datetime.datetime(2026, 2, 1).timestamp()),
                                          int(datetime.datetime(2026, 3, 1).timestamp()), "February 2026"))

call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
call("POST", "/api/history/refresh")
st, m = call("GET", "/api/manager-report")
check("off by default", st == 200 and m["enabled"] is False and m["mail_ready"] is True, m)
check("bad address refused", call("PUT", "/api/manager-report", {"enabled": True, "to": ["nope"]})[0] == 422)
check("day 1-28 only", call("PUT", "/api/manager-report", {"enabled": True, "day": 31})[0] == 422)
st, m = call("PUT", "/api/manager-report", {"enabled": True, "day": 1, "hour": 8, "to": ["owner@example.com"]})
check("saved, next one next month", st == 200 and m["enabled"] and m["next"] > time.time(), m)
st, p = call("GET", "/api/manager-report/preview?this_month=1")
txt = p.get("text", "")
check("this month so far, in plain words", st == 200 and "The web filter in" in txt and "website visits" in txt
      and "Keeping you safe" in txt and "dangerous sites stopped" in p["subject"], txt)
check("...no category keys", "social_networks" not in txt and "dl:" not in txt, txt)
st, p = call("GET", "/api/manager-report/preview")
check("last month: no traffic said plainly", st == 200 and "No traffic was recorded last month" in p["text"], p)
before = sum(1 for _ in open(tmp + "/got.jsonl")) if os.path.exists(tmp + "/got.jsonl") else 0
st, r = call("POST", "/api/manager-report/send")
time.sleep(0.5)
got = [json.loads(x) for x in open(tmp + "/got.jsonl")][before:]
mail = next((g for g in got if g["via"] == "smtp"), None)
check("sent by email to its own recipient", st == 200 and mail and mail["to"] == ["owner@example.com"]
      and "The web filter in" in mail["data"], (st, got))
check("in the admin log", '"manager report"' in open(tmp + "/logs/admin.jsonl").read())
sys.exit(1 if fails else 0)
