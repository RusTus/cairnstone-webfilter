#!/usr/bin/env python3
"""Alerts page API and real sending (see tests/test_alerts.sh). Usage: test_alerts.py URL TMP SMTP_PORT HOOK_PORT"""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

url, tmp, smtp, hook = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
fails = 0
PW = "test-mail-password-1"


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


def got():
    try:
        with open(tmp + "/got.jsonl") as f:
            return [json.loads(x) for x in f]
    except OSError:
        return []


def wait_for(fn, secs=10):
    for _ in range(int(secs * 5)):
        if fn():
            return True
        time.sleep(0.2)
    return False


EMAIL = {"enabled": True, "host": "localhost", "port": smtp, "security": "starttls", "user": "alerts", "password": PW,
         "sender": "filter@example.org", "to": ["it@example.org", "noc@example.org"]}
HOOK = {"enabled": True, "url": f"https://localhost:{hook}/hook", "format": "slack"}
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, s = call("GET", "/api/alerts")
check("settings: off by default", st == 200 and not s["email"]["enabled"] and not s["webhook"]["enabled"]
      and s["level"] == "critical", s)
check("a webhook must use HTTPS", call("PUT", "/api/alerts", {"webhook": {**HOOK, "url": "http://localhost/x"}})[0] == 422)
check("email needs someone to send to", call("PUT", "/api/alerts", {"email": {**EMAIL, "to": []}})[0] == 422)
check("no password over an unencrypted connection",
      call("PUT", "/api/alerts", {"email": {**EMAIL, "security": "none"}})[0] == 422)
check("a bad address is refused", call("PUT", "/api/alerts", {"email": {**EMAIL, "to": ["not an address"]}})[0] == 422)
st, s = call("PUT", "/api/alerts", {"level": "critical", "resolved": True, "email": EMAIL, "webhook": HOOK})
check("saved", st == 200 and s["email"]["enabled"] and s["email"]["has_password"] and "password" not in s["email"], s)
check("the password is never sent back", PW not in json.dumps(call("GET", "/api/alerts")[1]))
check("the settings file is private (0600)", oct(os.stat(tmp + "/alerts.json").st_mode & 0o777) == "0o600")
st, s = call("PUT", "/api/alerts", {"level": "critical", "resolved": True, "email": {**EMAIL, "password": None}, "webhook": HOOK})
check("saving without the password keeps it", st == 200 and s["email"]["has_password"], s)

st, r = call("POST", "/api/alerts/test", {"channel": "email"})
m = [x for x in got() if x["via"] == "smtp"]
check("test email sent", st == 200 and len(m) == 1, (st, r))
check("...over STARTTLS, certificate checked, signed in", m and m[0]["tls"] and m[0]["auth"] == ["alerts", PW])
check("...to everyone listed", m and m[0]["to"] == ["it@example.org", "noc@example.org"] and "Subject: [Web filter" in m[0]["data"])
st, r = call("POST", "/api/alerts/test", {"channel": "webhook"})
h = [x for x in got() if x["via"] == "webhook"]
check("test webhook sent (Slack format)", st == 200 and len(h) == 1 and "This is a test" in h[0]["body"]["text"], (st, r, h))

time.sleep(3)  # the first round only notes what is already showing
n0 = len(got())
with open(tmp + "/logs/dns.jsonl", "a") as f:
    f.write(json.dumps({"t": int(time.time()), "client": "192.0.2.77", "server": "192.0.2.1", "group": "Everyone",
                        "name": "evil-new.example", "type": "A", "action": "block", "category": "malware",
                        "answers": ["192.0.2.1"]}) + "\n")
check("a new alert arrives by email and webhook",
      wait_for(lambda: {x["via"] for x in got()[n0:] if "evil-new.example" in json.dumps(x)} == {"smtp", "webhook"}),
      got()[n0:])
new = got()[n0:]
mail = next(x for x in new if x["via"] == "smtp")
check("...saying what happened", "Malware blocked" in mail["data"] and "192.0.2.77" in mail["data"], mail["data"][-400:])
check("...and nothing that was already showing", len(new) == 2, len(new))
time.sleep(3)
check("not sent again", len(got()) == n0 + 2, len(got()) - n0)
st, s = call("GET", "/api/alerts")
check("the page shows the last send went through", s["last"]["ok"] is True and s["last"]["sent"] >= 1, s["last"])

call("PUT", "/api/alerts", {"level": "critical", "email": {**EMAIL, "enabled": False, "password": None},
                            "webhook": {**HOOK, "url": f"https://localhost:{hook}/fail"}})
st, r = call("POST", "/api/alerts/test", {"channel": "webhook"})
check("a failing webhook is reported", st == 502 and "500" in r["detail"], (st, r))
check("testing a channel that is off is refused", call("POST", "/api/alerts/test", {"channel": "email"})[0] == 409)
call("PUT", "/api/alerts", {"level": "critical", "email": {**EMAIL, "enabled": False, "password": None},
                            "webhook": {**HOOK, "url": f"https://127.0.0.1:{hook}/hook"}})
st, r = call("POST", "/api/alerts/test", {"channel": "webhook"})
check("a certificate that does not match the address is refused", st == 502, (st, r))
log = open(tmp + "/logs/admin.jsonl").read()
check("changes and tests are in the admin log, the password is not", '"action": "alerts"' in log and PW not in log)
sys.exit(1 if fails else 0)
