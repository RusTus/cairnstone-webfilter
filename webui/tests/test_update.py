#!/usr/bin/env python3
"""Settings, Updates: checking for a newer tested version (a stand-in GitHub), Update now, the result.
Against a running dev server (see tests/test_webui.sh). Usage: test_update.py URL ROOT FAKE_GH_STATE LOG_DIR"""
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

base, root, gh, log_dir = sys.argv[1:5]
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                     urllib.request.ProxyHandler({}))
plain = urllib.request.build_opener(urllib.request.ProxyHandler({}))
fails = 0
A, B, C = "a" * 40, "b" * 40, "c" * 40


def call(method, path, body=None, op=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with (op or opener).open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def github(**st):
    json.dump(st, open(gh, "w"))


os.makedirs(f"{root}/etc/wsa", exist_ok=True)
with open(f"{root}/etc/wsa/build", "w") as f:
    f.write(f"branch=main\ninstalled=2026-12-01T10:00:00Z\ncommit={A}\n")
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})

st, u = call("GET", "/api/update", op=plain)
check("needs sign-in", st == 401, st)
_, u = call("GET", "/api/update")
check("installed version shown", u["build"]["commit"] == A and u["build"]["branch"] == "main" and u["check"] is True, u)

github(tested=A, ready=A)
_, u = call("POST", "/api/update/check")
check("up to date", u["state"] == "up_to_date" and u["checked"], u)

github(tested=B, ready=B, ahead=1, messages=["x"])
_, u = call("GET", "/api/update?fresh=1")
check("the Updates page: a check minutes old is kept", u["state"] == "up_to_date", u)
sf = os.path.join(os.path.dirname(root), "state", "update.json")
st_ = json.load(open(sf))
st_["checked"] -= 3600
json.dump(st_, open(sf, "w"))
_, u = call("GET", "/api/update")
check("...other pages never check", u["state"] == "up_to_date", u)
_, u = call("GET", "/api/update?fresh=1")
check("...an hour old: checked again first, so it never says up to date from an old check",
      u["state"] == "available" and u["latest"]["commit"] == B, u)

github(tested=B, ready=C)
_, u = call("POST", "/api/update/check")
check("the programs on offer are for another commit: not offered yet", u["state"] == "testing", u)

github(tested=B, ready=B, ahead=2, messages=["Sites: show who is signed in at other sites", "Settings: Updates tab\n\nmore"])
_, u = call("POST", "/api/update/check")
check("a tested version is ready, with what changed", u["state"] == "available" and u["latest"]["commit"] == B
      and u["latest"]["count"] == 2 and [n["text"] for n in u["latest"]["notes"]] ==
      ["Settings: Updates tab", "Sites: show who is signed in at other sites"], u)

github(down=True)
_, u = call("POST", "/api/update/check")
check("GitHub unreachable: says so, keeps the last answer", u["state"] == "available" and "Could not reach" in (u["error"] or ""), u)
github(tested=B, ready=B, ahead=1, messages=["x"])

st, r = call("POST", "/api/update/run", {"commit": C})
check("another commit than the one offered is refused", st == 409, (st, r))
st, r = call("POST", "/api/update/run", {"commit": B})
check("Update now starts", st == 200 and r.get("started"), (st, r))
_, u = call("GET", "/api/update")
check("updated: the new version is installed, the result and log shown",
      u["build"]["commit"] == B and u["last"] and u["last"]["ok"] and "Installed." in u["log"], u)
check("...and no longer says Update ready, without checking again", u["state"] == "up_to_date" and not u["running"], u)
_, u = call("POST", "/api/update/check")
check("then up to date", u["state"] == "up_to_date", u)
st, r = call("POST", "/api/update/run", {"commit": B})
check("nothing to install: refused", st == 409, (st, r))

_, u = call("PUT", "/api/update/settings", {"check": False})
check("background checks can be turned off", u["check"] is False, u)
call("PUT", "/api/update/settings", {"check": True})
check("automatic updates off by default", u["auto"] is False and u["night"] == [0, 24], u)
_, u = call("PUT", "/api/update/settings", {"check": False, "auto": True})
check("automatic updates on (checks stay on)", u["auto"] is True and u["check"] is True, u)
github(tested=C, ready=C, ahead=1, messages=["y"])
call("POST", "/api/update/check")
_, u = call("GET", "/api/update")
check("automatic: a tested version found at night installs by itself",
      u["build"]["commit"] == C and u["last"] and u["last"]["ok"], u)
with open(f"{root}/etc/wsa/build", "w") as f:  # as if C did not start and the box went back to B
    f.write(f"branch=main\ninstalled=2026-12-01T10:00:00Z\ncommit={B}\n")
_, u = call("POST", "/api/update/check")
check("automatic: a version is tried once, then waits for an administrator",
      u["build"]["commit"] == B and u["state"] == "available", u)
call("PUT", "/api/update/settings", {"check": True, "auto": False})
with open(f"{log_dir}/admin.jsonl") as f:
    log = [json.loads(x) for x in f if '"update"' in x]
check("admin log: update started", any(x.get("what") == "run" and x.get("commit") == B for x in log), log[-3:])
check("admin log: automatic update", any(x.get("what") == "run" and x.get("user") == "automatic" and x.get("commit") == C
                                          for x in log), log[-3:])

sys.exit(1 if fails else 0)
