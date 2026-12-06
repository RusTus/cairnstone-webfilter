#!/usr/bin/env python3
"""New devices wait (see tests/test_webui.sh). Usage: test_quarantine.py URL TMP"""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

url, tmp = sys.argv[1:3]
assign = tmp + "/state/assign.json"
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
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


def sense(devs):
    with open(os.environ["WSA_SENSE_STATE"], "w") as f:
        json.dump({"version": 1, "devices": {m: {"mac": m, "first": first, "last": int(time.time()), "ips": {ip: int(time.time())},
                                                 "names": {}, "os": "Windows", "kind": "Computer", "private_mac": False}
                                             for m, ip, first in devs}}, f)


try:
    before = open(os.environ["WSA_SENSE_STATE"]).read()
except OSError:
    before = None
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
groups = [g for g in call("GET", "/api/policy")[1]["groups"] if g.get("kind") != "iot"]
wait_in = groups[0]["name"]
check("off by default", call("GET", "/api/quarantine")[1]["enabled"] is False)
check("a group is needed", call("PUT", "/api/quarantine", {"enabled": True, "group": "Nobody"})[0] == 422)
iot = [g for g in call("GET", "/api/policy")[1]["groups"] if g.get("kind") == "iot"]
if iot:
    check("not the IoT group", call("PUT", "/api/quarantine", {"enabled": True, "group": iot[0]["name"]})[0] == 422)
OLD, NEW, NEW2 = "00:00:5e:00:53:51", "00:00:5e:00:53:52", "00:00:5e:00:53:53"
sense([(OLD, "192.0.2.51", 1)])
st, q = call("PUT", "/api/quarantine", {"enabled": True, "group": wait_in})
check("turned on", st == 200 and q["enabled"] and q["group"] == wait_in and q["waiting"] == [], q)
later = q["since"] + 5
sense([(OLD, "192.0.2.51", 1), (NEW, "192.0.2.52", later), (NEW2, "192.0.2.53", later)])
st, q = call("GET", "/api/quarantine")
check("new devices wait, old ones do not", sorted(x["ip"] for x in q["waiting"]) == ["192.0.2.52", "192.0.2.53"], q)
st, devs = call("GET", "/api/devices?within=3650")
w = {d["ip"]: d.get("waiting") for d in devs if d["ip"].startswith("192.0.2.5")}
check("the devices list says so", w.get("192.0.2.52") is True and not w.get("192.0.2.51"), w)
st, d = call("GET", "/api/devices/192.0.2.52")
check("...and the device page, with the group", d.get("waiting") == wait_in, d.get("waiting"))
# the assignment file is rewritten on changes: a let-in rewrites it
st, r = call("POST", "/api/quarantine/let-in", {"ip": "192.0.2.52"})
check("let one in", st == 200 and r["let_in"] == 1, r)
a = json.load(open(assign))
check("...the other still waits in its group, the one let in does not", a.get("192.0.2.53") == wait_in
      and a.get("192.0.2.52") != wait_in, a)
check("letting in a device that is not waiting is refused", call("POST", "/api/quarantine/let-in", {"ip": "192.0.2.51"})[0] == 404)
st, r = call("PUT", "/api/devices/192.0.2.53/role", {"role": "normal"})
check("saying what it is lets it in", st == 200 and call("GET", "/api/quarantine")[1]["waiting"] == [], r)
st, q = call("PUT", "/api/quarantine", {"enabled": False, "group": ""})
check("turned off", st == 200 and q["enabled"] is False and q["group"] == wait_in, q)
if before is None:
    os.remove(os.environ["WSA_SENSE_STATE"])
else:
    open(os.environ["WSA_SENSE_STATE"], "w").write(before)   # (later tests count devices and alerts)
sys.exit(1 if fails else 0)
