#!/usr/bin/env python3
"""IoT devices (see tests/test_webui.sh). Usage: test_iot.py URL TMP"""
import http.cookiejar
import json
import os
import sys
import time
import tomllib
import urllib.error
import urllib.request

url, tmp = sys.argv[1:3]
filt, assign = tmp + "/filter.toml", tmp + "/state/assign.json"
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


now = int(time.time())
with open(os.environ["WSA_SENSE_STATE"], "w") as f:
    json.dump({"version": 1, "devices": {
        "00:00:5e:00:53:41": {"mac": "00:00:5e:00:53:41", "first": 1, "last": now, "ips": {"192.0.2.41": now},
                              "names": {}, "os": "Google Cast", "kind": "TV / media", "private_mac": False},
        "00:00:5e:00:53:42": {"mac": "00:00:5e:00:53:42", "first": 1, "last": now, "ips": {"192.0.2.42": now},
                              "names": {"ACCT-PC-09": ["DHCP"]}, "os": "Windows", "kind": "Computer", "private_mac": False}}}, f)
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, devs = call("GET", "/api/devices?within=3650")
tv = next((d for d in devs if d["ip"] == "192.0.2.41"), {})
pc = next((d for d in devs if d["ip"] == "192.0.2.42"), {})
check("a Chromecast is suggested as IoT", tv.get("iot") is False and "TV" in (tv.get("iot_hint") or ""), tv)
check("a computer is not", pc.get("iot_hint") is None, pc)
check("a device the box has no network card for cannot be marked",
      call("PUT", "/api/devices/192.0.2.250/iot", {"on": True})[0] == 422)
st, r = call("PUT", "/api/devices/192.0.2.41/iot", {"on": True})
check("mark as IoT", st == 200 and r["iot"] and r["group"] == "IoT", (st, r))
with open(filt, "rb") as f:
    g = tomllib.load(f)["group"][0]
check("the IoT group was made, first, with only the security categories and no DNS blocking",
      g["name"] == "IoT" and g["kind"] == "iot" and g["subnets"] == [] and g["block_doh"] is False
      and sorted(g["block_categories"]) == ["cryptojacking", "malware", "phishing", "threats"], g)
check("the device is assigned to it", json.load(open(assign)).get("192.0.2.41") == "IoT")
st, devs = call("GET", "/api/devices?within=3650")
check("shown as IoT", next(d for d in devs if d["ip"] == "192.0.2.41")["iot"] is True)
call("PUT", "/api/devices/192.0.2.42/iot", {"on": True})
with open(filt, "rb") as f:
    check("one IoT group, however many devices", sum(x.get("kind") == "iot" for x in tomllib.load(f)["group"]) == 1)
# saving the policy keeps the IoT group's settings to what it is
st, p = call("GET", "/api/policy")
iot = dict(p["groups"][0], block_categories=["games", "malware"], block_doh=True, ad_groups=["Staff"], deny=["ads.example"])
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [iot] + p["groups"][1:]})
with open(filt, "rb") as f:
    g = tomllib.load(f)["group"][0]
check("the IoT group cannot be given content categories or members, but keeps its lists",
      st == 200 and "games" not in g["block_categories"] and g["block_doh"] is False and not g.get("ad_groups")
      and g["deny"] == ["ads.example"], (st, r, g))
st, p = call("GET", "/api/policy")
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": p["groups"] + [dict(p["groups"][0], name="IoT 2")]})
check("only one IoT group", st == 422, (st, r))
st, r = call("PUT", "/api/devices/192.0.2.41/iot", {"on": False})
call("PUT", "/api/devices/192.0.2.42/iot", {"on": False})
check("unmark", st == 200 and "192.0.2.41" not in json.load(open(assign)), r)
# "What it is": one setting per device, the same from Devices and Logged-on users
st, r = call("PUT", "/api/devices/192.0.2.42/role", {"role": "server"})
st2, u = call("GET", "/api/users")
check("What it is: Server puts the device's network card on the Servers list",
      st == 200 and "00:00:5e:00:53:42" in u.get("servers", []), (st, r, u.get("servers")))
st, devs = call("GET", "/api/devices?within=3650")
check("...and Devices shows it as a server", next(d for d in devs if d["ip"] == "192.0.2.42")["role"] == "server")
st, r = call("PUT", "/api/devices/192.0.2.42/role", {"role": "iot"})
st2, u = call("GET", "/api/users")
st3, devs = call("GET", "/api/devices?within=3650")
check("one at a time: IoT takes it off the Servers list", st == 200 and "00:00:5e:00:53:42" not in u.get("servers", [])
      and next(d for d in devs if d["ip"] == "192.0.2.42")["role"] == "iot", (st, r))
st, r = call("PUT", "/api/devices/192.0.2.42/role", {"role": "normal"})
st3, devs = call("GET", "/api/devices?within=3650")
check("back to normal", st == 200 and next(d for d in devs if d["ip"] == "192.0.2.42")["role"] == "normal", r)
check("IoT needs the network card", call("PUT", "/api/devices/192.0.2.250/role", {"role": "iot"})[0] == 422)
check("unknown kinds refused", call("PUT", "/api/devices/192.0.2.42/role", {"role": "toaster"})[0] == 422)
log = open(tmp + "/logs/admin.jsonl").read()
check("in the admin log", '"what": "device-iot"' in log)
st, p = call("GET", "/api/policy")
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [g for g in p["groups"] if g.get("kind") != "iot"]})
check("(IoT group removed)", st == 200, r)
sys.exit(1 if fails else 0)
