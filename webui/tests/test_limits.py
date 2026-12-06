#!/usr/bin/env python3
"""Time and data limits: saved with a policy group, counted from today's logs, the used-up devices written to the
filter's limits file. Against a running dev server (see tests/test_webui.sh). Usage: test_limits.py URL TMP"""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

base, tmp = sys.argv[1], sys.argv[2]
fails = 0
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
LIMITS = os.path.join(tmp, "state", "limits.json")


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


call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
_, pol = call("GET", "/api/policy")
groups = pol["groups"]
every = groups[0]
name = every["name"]


def save(limits):
    _, p = call("GET", "/api/policy")
    gs = p["groups"]
    gs[0]["limit"] = limits
    return call("PUT", "/api/policy", {"version": p["version"], "groups": gs})


for bad, why in (([{"name": "Nothing", "categories": ["games"]}], "neither minutes nor megabytes"),
                 ([{"name": "Sec", "categories": ["malware"], "minutes": 5}], "a security category"),
                 ([{"name": "App", "categories": ["app:tiktok"], "minutes": 5}], "an app"),
                 ([{"name": "A", "minutes": 5}, {"name": "a", "mb": 5}], "two with the same name"),
                 ([{"name": "Long", "minutes": 2000}], "more than a day")):
    st, r = save(bad)
    check("refused: " + why, st == 422, (st, r))

st, r = save([{"name": "Games", "categories": ["games"], "minutes": 2}, {"name": "Data", "mb": 5}])
check("limits saved", st == 200, (st, r))
_, pol = call("GET", "/api/policy")
check("...and read back", pol["groups"][0]["limit"] == [{"name": "Games", "categories": ["games"], "minutes": 2},
                                                         {"name": "Data", "categories": [], "mb": 5}], pol["groups"][0]["limit"])
text = open(os.path.join(tmp, "filter.toml")).read()
check("...as [[group.limit]] in the filter's settings", "[[group.limit]]" in text and "minutes = 2" in text, text[-400:])

t = time.localtime()
today = int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, -1)))
now = max(int(time.time()), today + 600)


def dns(t, client, site, cat, action="pass"):
    return {"t": t, "client": client, "server": "192.0.2.1", "group": name, "name": site, "type": "A", "action": action,
            "category": cat}


with open(os.path.join(tmp, "logs", "dns.jsonl"), "a") as f:
    for row in (dns(now - 300, "192.0.2.41", "game.example", "games"), dns(now - 200, "192.0.2.41", "game.example", "games"),
                dns(now - 100, "192.0.2.41", "game.example", "games"), dns(now - 100, "192.0.2.42", "game.example", "games"),
                dns(now - 90, "192.0.2.42", "game2.example", "games", "block")):
        f.write(json.dumps(row) + "\n")
with open(os.path.join(tmp, "logs", "flows.jsonl"), "a") as f:
    f.write(json.dumps({"t": now - 50, "client": "192.0.2.43", "server": "192.0.2.80", "sni": "big.example", "action": "end",
                        "group": name, "proto": "tcp", "bytes_up": 1000, "bytes_down": 6_000_000, "secs": 30}) + "\n")
got = {}
for _ in range(30):
    st, lim = call("GET", "/api/limits")
    try:
        got = json.load(open(LIMITS))
    except (OSError, ValueError):
        got = {}
    if "192.0.2.43" in got and "192.0.2.41" in got:
        break
    time.sleep(0.3)
check("a device over its time limit is written for the filter", got.get("192.0.2.41") == ["games"], got)
check("...a device over the data limit is blocked for everything", got.get("192.0.2.43") == ["*"], got)
check("...a device under its limits is not (blocked lookups do not count)", "192.0.2.42" not in got, got)
g = next((x for x in lim.get("groups", []) if x["group"] == name), {})
gl = {x["name"]: x for x in g.get("limits", [])}
dev = {d["client"]: d for d in gl.get("Games", {}).get("devices", [])}
check("the page shows each device's use", dev.get("192.0.2.41", {}).get("minutes") == 3 and dev["192.0.2.41"]["over"]
      and dev.get("192.0.2.42", {}).get("minutes") == 1 and not dev["192.0.2.42"]["over"], gl.get("Games"))
d43 = next((d for d in gl.get("Data", {}).get("devices", []) if d["client"] == "192.0.2.43"), {})
check("...and megabytes", d43.get("mb") == 6.0 and d43.get("over"), gl.get("Data"))

st, r = save([])
call("GET", "/api/limits")
check("no limits: nobody is blocked", st == 200 and json.load(open(LIMITS)) == {}, (st, r, open(LIMITS).read()))
sys.exit(1 if fails else 0)
