#!/usr/bin/env python3
"""Diagnostic report and hardware line in the web UI, against a running dev server (tests/test_webui.sh).
Usage: test_report_api.py URL"""
import http.cookiejar
import json
import re
import sys
import urllib.error
import urllib.request

base = sys.argv[1]
fails = 0


def session(user, pw):
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                     urllib.request.ProxyHandler({}))
    call(op, "POST", "/api/auth/login", {"username": user, "password": pw})
    return op


def call(op, method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(req, timeout=60) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


ad = session("admin", "admin")
st, s = call(ad, "GET", "/api/status")
hw = s.get("system", {}).get("hardware", {})
check("status says what hardware this is", st == 200 and hw.get("kind", "").startswith("Appliance hardware: MSI H110"), hw)
check("with its fingerprint", re.fullmatch(r"hw-[0-9a-f]{10}", hw.get("fingerprint", "")) is not None, hw)
st, r = call(ad, "GET", "/api/status/report")
text = r.get("text", "")
check("report for an administrator", st == 200 and all(f"== {x} ==" in text for x in
      ("Version", "Hardware", "Network ports", "Bridge and fail-open", "Services", "Filtering", "Memory and disk")), r)
check("report blanks MAC addresses and secrets", not re.search(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", text)
      and "hunter2" not in text and "10.1.2.3" in text)
st, r = call(ad, "GET", "/api/status/report?private=true")
check("report hiding IP addresses", st == 200 and "10.1.2.3" not in r.get("text", "x10.1.2.3"))
_, log = call(ad, "GET", "/api/adminlog?action=report")
check("making a report is in the admin log", any(e.get("action") == "report" for e in log.get("rows", [])), log)
hd = session("helpdesk", "helpdesk")
check("help desk cannot make one", call(hd, "GET", "/api/status/report")[0] == 403)
check("help desk still sees the hardware line", call(hd, "GET", "/api/status")[1]["system"].get("hardware", {}).get("kind"))
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
