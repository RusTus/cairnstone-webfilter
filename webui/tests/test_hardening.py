#!/usr/bin/env python3
"""Help desk (read-only) accounts, two-step sign-in and the admin log, against a running dev server
(see tests/test_webui.sh). Usage: test_hardening.py URL"""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb.totp import code_at  # noqa: E402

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
        try:
            return e.code, json.load(e)
        except ValueError:
            return e.code, {}


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


# RFC 6238 test vector (SHA-1, T=59s): 94287082, last 6 digits
check("TOTP matches the RFC test vector", code_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59 // 30) == "287082")

# ---- help desk: reads, changes nothing, no secrets
hd = session()
st, r = call(hd, "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
check("help desk signs in", st == 200, (st, r))
st, me = call(hd, "GET", "/api/auth/me")
check("help desk role", me.get("role") == "viewer" and me.get("totp") is False, me)
st, pol = call(hd, "GET", "/api/policy")
check("help desk reads the policy", st == 200, st)
st, r = call(hd, "PUT", "/api/policy", {"version": pol.get("version"), "groups": pol.get("groups")})
check("help desk cannot save the policy", st == 403 and "help desk" in r.get("detail", ""), (st, r))
for method, path in (("GET", "/api/wall/settings"), ("GET", "/api/users/setup"), ("GET", "/api/users/script"),
                     ("GET", "/api/adminlog"), ("GET", "/api/auth/accounts"), ("POST", "/api/backup/now"),
                     ("POST", "/api/backup/download"), ("PUT", "/api/alerts"), ("POST", "/api/auth/totp/reset")):
    st, _ = call(hd, method, path, {"user": "admin"} if method != "GET" else None)
    check(f"help desk refused: {method} {path}", st == 403, st)
st, _ = call(hd, "GET", "/api/backup")
check("help desk sees the backup list", st == 200, st)

# ---- two-step sign-in for the help desk account
st, s = call(hd, "POST", "/api/auth/totp/start")
check("start two-step sign-in", st == 200 and len(s.get("secret", "")) >= 32 and s["uri"].startswith("otpauth://totp/"), s)
secret = s["secret"]
check("not on before it is confirmed", call(hd, "GET", "/api/auth/totp")[1].get("on") is False)
st, r = call(hd, "POST", "/api/auth/totp/confirm", {"code": "000000" if code_at(secret, int(time.time() // 30)) != "000000" else "111111"})
check("wrong code does not turn it on", st == 422, (st, r))
step = int(time.time() // 30)
st, r = call(hd, "POST", "/api/auth/totp/confirm", {"code": code_at(secret, step)})
recovery = r.get("recovery", [])
check("turned on, with 8 recovery codes", st == 200 and len(recovery) == 8, (st, r))
st, info = call(hd, "GET", "/api/auth/totp")
check("shows on", info.get("on") is True and info.get("recovery_left") == 8, info)
st, r = call(hd, "POST", "/api/auth/totp/start")
check("cannot start again while on", st == 409, st)
call(hd, "POST", "/api/auth/logout")

s2 = session()
st, r = call(s2, "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
check("password alone asks for the code", st == 200 and r.get("need_code") is True, (st, r))
check("no session without the code", call(s2, "GET", "/api/auth/me")[0] == 401)
st, r = call(s2, "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk", "code": code_at(secret, step)})
check("a code works only once", st == 401, (st, r))
st, r = call(s2, "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk", "code": code_at(secret, step + 1)})
check("signs in with the next code", st == 200 and r.get("user") == "helpdesk", (st, r))
check("signed in", call(s2, "GET", "/api/auth/me")[1].get("totp") is True)
s3 = session()
st, r = call(s3, "POST", "/api/auth/login", {"username": "helpdesk", "password": "nope", "code": code_at(secret, step + 1)})
check("a right code does not help a wrong password", st == 401, st)
st, r = call(s3, "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk", "code": recovery[0]})
check("a recovery code works", st == 200, (st, r))
st, r = call(session(), "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk", "code": recovery[0]})
check("a recovery code is used up", st == 401, (st, r))
check("7 recovery codes left", call(s3, "GET", "/api/auth/totp")[1].get("recovery_left") == 7)

# ---- an administrator resets it (lost phone)
ad = session()
call(ad, "POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, acc = call(ad, "GET", "/api/auth/accounts")
by = {a["user"]: a for a in acc.get("accounts", [])}
check("accounts list roles and two-step", by.get("helpdesk", {}).get("totp") is True
      and by["helpdesk"]["role"] == "viewer" and by.get("admin", {}).get("role") == "admin", acc)
st, r = call(ad, "POST", "/api/auth/totp/reset", {"user": "helpdesk"})
check("admin resets it", st == 200, (st, r))
st, r = call(session(), "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
check("password alone again after reset", st == 200 and "need_code" not in r, (st, r))

# ---- admin log viewer
st, log = call(ad, "GET", "/api/adminlog?who=helpdesk&action=sign-in&limit=200")
rows = log.get("rows", [])
check("admin log: sign-ins of one account", st == 200 and rows and all(x["user"] == "helpdesk" and x["action"] == "sign-in" for x in rows), log)
check("admin log: newest first", [x["t"] for x in rows] == sorted((x["t"] for x in rows), reverse=True))
check("admin log: failed codes recorded", any(x.get("why") == "wrong code" for x in rows))
check("admin log: lists users and actions", "helpdesk" in log.get("users", []) and "two-step sign-in" in log.get("actions", []), log.get("actions"))
st, log = call(ad, "GET", "/api/adminlog?q=reset")
check("admin log: search", log.get("rows") and all("reset" in json.dumps(x) for x in log["rows"]), log)
st, one = call(ad, "GET", "/api/adminlog?limit=1")
check("admin log: more", len(one.get("rows", [])) == 1 and one.get("more") is True, one)
st, older = call(ad, "GET", f"/api/adminlog?limit=5&before={one['rows'][0]['t']}")
check("admin log: older page", all(x["t"] < one["rows"][0]["t"] for x in older.get("rows", [])), older)
check("admin log: secrets never logged", "helpdesk\", \"password" not in json.dumps(call(ad, "GET", "/api/adminlog?limit=1000")[1]))
sys.exit(1 if fails else 0)
