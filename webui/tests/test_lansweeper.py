#!/usr/bin/env python3
"""Settings, Lansweeper (see tests/test_webui.sh; a stand-in API). Usage: test_lansweeper.py URL TMP"""
import http.cookiejar
import json
import os
import stat
import sys
import urllib.error
import urllib.request

url, tmp = sys.argv[1:3]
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


call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, r = call("GET", "/api/lansweeper/device?ip=192.0.2.41")
check("off until set up: says so, asks nothing", st == 200 and r == {"enabled": False}, r)
st, r = call("POST", "/api/lansweeper/sites", {"token": "wrong"})
check("a bad token is refused, with what to do", st == 502 and "token" in r.get("detail", ""), (st, r))
st, r = call("POST", "/api/lansweeper/sites", {"token": "good-token"})
check("the token's sites are listed", st == 200 and r["sites"][0] == {"id": "site-1", "name": "Main office"}, r)
check("turning it on without a site is refused",
      call("PUT", "/api/lansweeper", {"enabled": True, "token": "good-token", "site_id": ""})[0] == 422)
st, r = call("PUT", "/api/lansweeper", {"enabled": True, "token": "good-token", "site_id": "site-1", "site_name": "Main office"})
check("saved", st == 200 and r["enabled"] and r["has_token"] and r["site_name"] == "Main office", r)
check("the token is never sent back", "good-token" not in json.dumps(call("GET", "/api/lansweeper")[1]))
check("...and kept readable by root only", stat.S_IMODE(os.stat(tmp + "/lansweeper.json").st_mode) == 0o600)
st, r = call("POST", "/api/lansweeper/test", {})
check("test: the site and how many assets", st == 200 and r["site"] == "Main office" and r["assets"] == 3, r)
check("a field the API does not know is left out and named", "assetBasicInfo.ipLocation" in r.get("left_out", []), r)
st, r = call("GET", "/api/lansweeper/device?ip=192.0.2.200&mac=00-00-5e-00-53-41")
a = (r.get("assets") or [{}])[0]
check("a device is found by its network card, whatever the MAC format", st == 200 and a.get("name") == "ENG-PC-07", r)
check("...with its details and link", a.get("serial") == "TESTSERIAL1" and a.get("model") == "Precision 3660"
      and a.get("os") == "Windows 11 Pro" and a.get("user") == "jsmith" and a.get("url", "").startswith("https://"), a)
st, r = call("GET", "/api/lansweeper/device?ip=192.0.2.90")
check("...or by its address", r.get("assets", [{}])[0].get("name") == "PRN-OFFICE", r)
st, r = call("GET", "/api/lansweeper/device?ip=192.0.2.251&name=eng-pc-07.example.org")
check("...or by its name (short, any case)", r.get("assets", [{}])[0].get("name") == "ENG-PC-07", r)
st, r = call("GET", "/api/lansweeper/device?ip=192.0.2.250")
check("nothing known: an empty list", st == 200 and r.get("assets") == [], r)
st, r = call("GET", "/api/lansweeper/person?name=EXAMPLE%5Cjsmith")
check("a person's computers, by the last logged-on user", sorted(x["name"] for x in r.get("assets", [])) == ["ENG-LT-02", "ENG-PC-07"], r)
call("PUT", "/api/lansweeper", {"enabled": True, "site_id": "site-2", "site_name": "Branch"})
st, r = call("POST", "/api/lansweeper/test", {})
check("test: no assets, and what Lansweeper said about it", st == 502 and "Not allowed to read assets" in r.get("detail", ""), r)
lo = call("GET", "/api/lansweeper")[1].get("left_out")
check("...without leaving fields out for it", set(lo) <= {"assetBasicInfo.ipLocation"}, lo)
call("PUT", "/api/lansweeper", {"enabled": True, "site_id": "site-3", "site_name": "Depot"})
st, r = call("POST", "/api/lansweeper/test", {})
check("a field that breaks the answer without naming itself is found and left out", st == 200 and r["assets"] == 3
      and r["sample"] and "assetCustom.warrantyDate" in r.get("left_out", []) and not r.get("notes"), r)
st, r = call("DELETE", "/api/lansweeper")
check("disconnect wipes the token and site from the box", st == 200 and not r["has_token"] and not r["enabled"]
      and not r["site_id"] and not os.path.exists(tmp + "/lansweeper.json"), r)
check("...and lookups stop", call("GET", "/api/lansweeper/device?ip=192.0.2.90")[1] == {"enabled": False})
call("PUT", "/api/lansweeper", {"enabled": True, "token": "good-token", "site_id": "site-1", "site_name": "Main office"})
call("POST", "/api/auth/logout")
call("POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
check("the help desk can look up", call("GET", "/api/lansweeper/device?ip=192.0.2.90")[0] == 200)
check("...but not change the settings", call("PUT", "/api/lansweeper", {"enabled": False})[0] == 403)
check("...or disconnect it", call("DELETE", "/api/lansweeper")[0] == 403)
sys.exit(1 if fails else 0)
