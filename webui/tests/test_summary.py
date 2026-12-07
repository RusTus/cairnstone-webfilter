#!/usr/bin/env python3
"""Summary report by email, after test_alerts.py set up the stand-in mail server (see tests/test_alerts.sh).
Usage: test_summary.py URL TMP"""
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


# when it is due (local time), worked out in-process
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("WSA_STATE_DIR", tmp + "/unit-state")
from wsaweb import summary  # noqa: E402
wed = datetime.datetime(2026, 3, 4, 10, 30).timestamp()  # a Wednesday
check("daily: today's when past the hour", summary.due({"every": "daily", "hour": 7, "weekday": 0}, wed)
      == datetime.datetime(2026, 3, 4, 7).timestamp())
check("daily: yesterday's before the hour", summary.due({"every": "daily", "hour": 11, "weekday": 0}, wed)
      == datetime.datetime(2026, 3, 3, 11).timestamp())
check("weekly: the last Monday", summary.due({"every": "weekly", "hour": 7, "weekday": 0}, wed)
      == datetime.datetime(2026, 3, 2, 7).timestamp())
check("weekly: same day, before the hour, goes a week back", summary.due({"every": "weekly", "hour": 11, "weekday": 2}, wed)
      == datetime.datetime(2026, 2, 25, 11).timestamp())

call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
call("POST", "/api/history/refresh")
st, s = call("GET", "/api/summary")
check("off by default, mail server known", st == 200 and s["enabled"] is False and s["mail_ready"] is True, s)
check("bad address refused", call("PUT", "/api/summary", {"enabled": True, "to": ["nope"]})[0] == 422)
check("daily or weekly only", call("PUT", "/api/summary", {"enabled": True, "every": "hourly"})[0] == 422)
st, s = call("PUT", "/api/summary", {"enabled": True, "every": "weekly", "weekday": 0, "hour": 7, "to": ["boss@example.com"]})
check("saved", st == 200 and s["enabled"] and s["next"] > time.time(), (st, s))
st, p = call("GET", "/api/summary/preview")
check("preview", st == 200 and "Weekly summary" in p["text"] and "Lookups:" in p["text"] and "blocked" in p["subject"], p)
check("preview counts the logged traffic", "No traffic" not in p["text"], p["text"])
check("...what changed: the settings changed by whom", "What changed" in p["text"] and "Settings changed" in p["text"]
      and "  admin: " in p["text"], p["text"])
check("...not the sign-ins", "admin: Sign in" not in p["text"], p["text"])


class FakeIdent:
    sense = {"02:00:00:00:00:01": {"first": int(wed) - 3600, "ips": {"10.0.0.9": 5}, "maker": "Example Corp", "kind": "Phone"},
             "02:00:00:00:00:02": {"first": int(wed) - 30 * 86400, "ips": {"10.0.0.8": 5}}}


got_new = summary._new_devices(FakeIdent(), int(wed) - 7 * 86400, int(wed))
check("new devices: first seen in the period only", len(got_new) == 1 and "10.0.0.9" in got_new[0]
      and "Example Corp · Phone" in got_new[0], got_new)
before = sum(1 for _ in open(tmp + "/got.jsonl")) if os.path.exists(tmp + "/got.jsonl") else 0
st, r = call("POST", "/api/summary/send")
check("send now", st == 200, (st, r))
time.sleep(0.5)
got = [json.loads(x) for x in open(tmp + "/got.jsonl")][before:]
mail = next((g for g in got if g["via"] == "smtp"), None)
check("arrived by email, over TLS, to its own recipient", mail and mail["tls"] and mail["to"] == ["boss@example.com"]
      and "Weekly summary" in mail["data"], got)
check("turning it on does not send a report for the past at once",
      len([g for g in got if g["via"] == "smtp"]) == 1, got)
log = open(tmp + "/logs/admin.jsonl").read()
check("in the admin log", '"summary report"' in log)
sys.exit(1 if fails else 0)
