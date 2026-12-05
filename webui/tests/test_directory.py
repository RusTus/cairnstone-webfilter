#!/usr/bin/env python3
"""Settings, Directory against the dev server, with ldap3's offline mock directory (tests/ldap_mock.json, see
tests/test_webui.sh). Usage: test_directory.py URL TMPDIR"""
import http.cookiejar
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

base, tmp = sys.argv[1:3]
fails = 0


def opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))


def call(op, method, path, body=None, headers=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json", **(headers or {})},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def session(user, pw):
    op = opener()
    st, _ = call(op, "POST", "/api/auth/login", {"username": user, "password": pw})
    return op, st


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{tmp}/ca.key", "-out", f"{tmp}/ca.pem",
                "-days", "30", "-subj", "/CN=School Root CA"], check=True, capture_output=True)
CA = open(f"{tmp}/ca.pem").read()

ad, _ = session("admin", "admin")
hd, _ = session("helpdesk", "helpdesk")
st, d = call(hd, "GET", "/api/directory")
check("standard: nothing set, library there", st == 200 and d["servers"] == [] and not d["has_password"] and not d["signin"]
      and d["available"] and "bind_password" not in d, d)
cfg = {"kind": "ad", "servers": ["dc1.school.local"], "security": "ldaps", "base": "DC=school,DC=local",
       "bind_user": "cn=svc-filter,ou=Service,dc=school,dc=local", "bind_password": "svc-pass", "ca": CA,
       "signin": True, "admin_groups": ["Filter Admins"], "viewer_groups": ["Teachers"], "lookup_groups": True}
check("help desk cannot change it", call(hd, "PUT", "/api/directory", cfg)[0] == 403)
check("sign-in without a server refused", call(ad, "PUT", "/api/directory", {**cfg, "servers": []})[0] == 422)
check("sign-in without groups refused", call(ad, "PUT", "/api/directory", {**cfg, "admin_groups": [], "viewer_groups": []})[0] == 422)
check("odd server name refused", call(ad, "PUT", "/api/directory", {**cfg, "servers": ["dc1;rm -rf"]})[0] == 422)
check("not a certificate refused", call(ad, "PUT", "/api/directory", {**cfg, "ca": "hello"})[0] == 422)
check("odd base DN refused", call(ad, "PUT", "/api/directory", {**cfg, "base": "school.local"})[0] == 422)

st, t = call(ad, "POST", "/api/directory/test", {**cfg, "bind_password": "nope"})
check("test: wrong service password named", st == 200 and not t["ok"] and "password is wrong" in t["servers"][0]["steps"][-1]["what"], t)
st, t = call(ad, "POST", "/api/directory/test", cfg)
check("test: connected, signed in, groups found", st == 200 and t["ok"] and t["servers"][0]["base"] == "DC=school,DC=local"
      and "4 groups" in t["servers"][0]["steps"][-1]["what"], t)
check("nothing saved by a test", call(hd, "GET", "/api/directory")[1]["servers"] == [])

st, d = call(ad, "PUT", "/api/directory", cfg)
check("saved; password never sent back; the CA described", st == 200 and d["has_password"] and "bind_password" not in d
      and d["ca_info"] and "School Root CA" in d["ca_info"][0]["subject"] and len(d["ca_info"][0]["sha256"]) > 60, d)
st, d = call(ad, "PUT", "/api/directory", {**cfg, "bind_password": ""})
check("empty password keeps the saved one", st == 200 and d["has_password"] and call(ad, "POST", "/api/directory/test", {**cfg, "bind_password": ""})[1]["ok"])

st, g = call(hd, "GET", "/api/directory/groups?q=teach")
check("group search (Policy page)", st == 200 and g["groups"] == ["Teachers"], g)
st, w = call(ad, "POST", "/api/directory/lookup", {"name": "itech"})
check("check a person: nested groups, role", st == 200 and w["groups"] == ["Filter Admins", "IT Staff"] and w["role"] == "admin"
      and w["signs_in_as"] == "itech@school.local", w)
check("unknown person", call(ad, "POST", "/api/directory/lookup", {"name": "nobody"})[0] == 404)
# a group given by its full name means exactly that group (security audit: a same-named copy elsewhere is not it)
call(ad, "PUT", "/api/directory", {**cfg, "bind_password": "", "admin_groups": ["CN=Filter Admins, OU=Groups, DC=school, DC=local"]})
st, w = call(ad, "POST", "/api/directory/lookup", {"name": "itech"})
check("role by the group's full name", st == 200 and w["role"] == "admin", w)
call(ad, "PUT", "/api/directory", {**cfg, "bind_password": "", "admin_groups": ["CN=Filter Admins,OU=Elsewhere,DC=school,DC=local"]})
st, w = call(ad, "POST", "/api/directory/lookup", {"name": "itech"})
check("...a group of the same name elsewhere does not count", st == 200 and w["role"] is None, w)
call(ad, "PUT", "/api/directory", {**cfg, "bind_password": ""})

it, st = session("itech", "ian-pass")
me = call(it, "GET", "/api/auth/me")[1]
check("directory administrator signs in (through a nested group)", st == 200 and me["user"] == "itech@school.local" and me["role"] == "admin", me)
check("...and may change things", call(it, "PUT", "/api/directory", {**cfg, "bind_password": ""})[0] == 200)
an, st = session("SCHOOL\\ateacher", "ann-pass")
me = call(an, "GET", "/api/auth/me")[1]
check("help desk member signs in, read only", st == 200 and me["role"] == "viewer" and me["user"] == "ateacher@school.local"
      and call(an, "PUT", "/api/directory", cfg)[0] == 403, me)
check("someone in neither group refused", session("sstudent", "sam-pass")[1] == 401)
check("wrong directory password refused", session("itech", "ian-wrong")[1] == 401)
st, acc = call(ad, "GET", "/api/auth/accounts")
check("directory accounts listed after signing in", st == 200 and acc["directory"]["signin"]
      and any(a["user"] == "itech@school.local" and a.get("directory") and a["role"] == "admin" for a in acc["accounts"]), acc)

# groups for signed-in people whose domain controller script sent none
token = call(ad, "GET", "/api/users/setup")[1]["token"]
st, _ = call(opener(), "POST", "/api/logons", {"dc": "DC01", "events": [{"t": int(time.time()), "user": "sstudent", "domain": "SCHOOL",
                                                                          "ip": "192.0.2.77", "how": "kerberos"}]},
             {"Authorization": f"Bearer {token}"})
got = None
for _ in range(30):
    rows = call(ad, "GET", "/api/users")[1].get("users", [])
    got = next((r for r in rows if r["ip"] == "192.0.2.77"), None)
    if got and got.get("groups"):
        break
    time.sleep(0.2)
check("groups looked up in the directory", st == 200 and got and got.get("groups") == ["Students"] and got.get("groups_from") == "directory", got)

call(ad, "PUT", "/api/directory", {**cfg, "bind_password": "", "signin": False})
check("sign-in off: directory accounts refused", session("itech", "ian-pass")[1] == 401)
_, log = call(ad, "GET", "/api/adminlog?action=settings")
check("changes and tests in the admin log", {x.get("what") for x in log.get("rows", [])} >= {"directory", "directory test"}, log)
call(ad, "PUT", "/api/directory", {k: v for k, v in cfg.items()} | {"servers": [], "bind_user": "", "bind_password": "", "ca": "",
                                                                     "signin": False, "lookup_groups": False, "admin_groups": [], "viewer_groups": []})
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
