#!/usr/bin/env python3
"""Undo a policy change from the admin log (see tests/test_webui.sh). Usage: test_undo.py URL"""
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request

url = sys.argv[1]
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


def policy():
    return call("GET", "/api/policy")[1]


def save(edit):
    p = policy()
    groups = p["groups"]
    edit(groups)
    st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": groups})
    assert st == 200, r
    return call("GET", "/api/adminlog?action=policy&limit=1")[1]["rows"][0]


def first(groups):
    return next(g for g in groups if g.get("kind") != "iot")


call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
a = save(lambda gs: first(gs)["allow"].append("undo-a.example"))
check("a policy change is logged with an id", bool(a.get("id")), a)
save(lambda gs: first(gs)["allow"].append("later.example"))
st, r = call("POST", "/api/policy/revert", {"id": a["id"]})
al = first(policy()["groups"])["allow"]
check("undo takes back what that change added", st == 200 and "undo-a.example" not in al, (st, r, al))
check("...and keeps what was added since", "later.example" in al, al)
check("undoing twice is refused", call("POST", "/api/policy/revert", {"id": a["id"]})[0] == 409)
rows = call("GET", "/api/adminlog?action=policy&limit=5")[1]["rows"]
u = rows[0]
check("the undo is logged and points at the change", u.get("reverts") == a["id"], u)
check("...the change shows as undone", any(x.get("id") == a["id"] and x.get("undone") for x in rows))
st, r = call("POST", "/api/policy/revert", {"id": u["id"]})
check("an undo can be undone", st == 200 and "undo-a.example" in first(policy()["groups"])["allow"], (st, r))

ss = first(policy()["groups"])["safe_search"]
b = save(lambda gs: first(gs).update(safe_search=not ss))
save(lambda gs: first(gs).update(safe_search=ss))
st, r = call("POST", "/api/policy/revert", {"id": b["id"]})
check("a setting changed back already: nothing to undo", st == 409, (st, r))


def add_temp(gs):
    gs.append({**first(gs), "name": "Undo test", "subnets": ["198.51.100.0/24"], "allow": ["kept.example"],
               "ad_groups": [], "device_names": [], "kind": ""})


save(add_temp)
gone = save(lambda gs: gs.remove(next(g for g in gs if g["name"] == "Undo test")))
check("a removed group keeps its settings in the log", any(c.get("was", {}).get("allow") == ["kept.example"]
                                                            for c in gone["changes"]), gone["changes"])
st, r = call("POST", "/api/policy/revert", {"id": gone["id"]})
g = next((g for g in policy()["groups"] if g["name"] == "Undo test"), None)
check("undo brings a removed group back", st == 200 and g and g["subnets"] == ["198.51.100.0/24"] and g["allow"] == ["kept.example"], (st, r, g))
check("an unknown change is a 404", call("POST", "/api/policy/revert", {"id": "nope"})[0] == 404)
save(lambda gs: [gs.remove(x) for x in list(gs) if x["name"] == "Undo test"] and None or
     first(gs).update(allow=[x for x in first(gs)["allow"] if x not in ("undo-a.example", "later.example")]))
sys.exit(1 if fails else 0)
