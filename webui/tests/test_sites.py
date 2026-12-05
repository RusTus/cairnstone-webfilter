#!/usr/bin/env python3
"""Sites: AD sites from the domain controller script, this box's site, the don't-filter list, traffic passing
through. Against a running dev server (see tests/test_webui.sh).
Usage: test_sites.py URL FILTER_TOML LOG_DIR"""
import http.cookiejar
import json
import sys
import time
import tomllib
import urllib.error
import urllib.request

base, filter_toml, log_dir = sys.argv[1:4]
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                     urllib.request.ProxyHandler({}))
plain = urllib.request.build_opener(urllib.request.ProxyHandler({}))
fails = 0


def call(method, path, body=None, headers=None, op=None):
    h = {"X-WSA": "1", "Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(base + path, method=method, headers=h,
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


def through():
    with open(filter_toml, "rb") as f:
        return tomllib.load(f).get("through", [])


call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
token = call("GET", "/api/users/setup")[1]["token"]
auth = {"Authorization": f"Bearer {token}"}
now = int(time.time())

st, s = call("GET", "/api/sites")
check("no sites yet", st == 200 and s["site"] == "" and not (s["ad"] or {}).get("sites"), s)
SITES = {"HQ": ["198.51.100.0/24"], "East": ["203.0.113.0/25"], "Sales": ["203.0.113.128/25", "bad"]}
st, r = call("POST", "/api/logons", {"dc": "DC09", "events": [], "sites": SITES}, auth, op=plain)
check("the script sends AD's sites", st == 200, r)
_, s = call("GET", "/api/sites")
check("sites kept, a bad subnet left out", s["ad"]["sites"] == {"HQ": ["198.51.100.0/24"], "East": ["203.0.113.0/25"],
                                                               "Sales": ["203.0.113.128/25"]} and s["ad"]["dc"] == "DC09", s)
check("no site chosen: nothing passes through", through() == [], through())

st, r = call("PUT", "/api/sites", {"site": "Nowhere", "through": []})
check("an unknown site is refused", st == 422, r)
st, r = call("PUT", "/api/sites", {"site": "", "through": [{"net": "0.0.0.0/0", "note": ""}]})
check("everything unfiltered is refused", st == 422, r)
st, r = call("PUT", "/api/sites", {"site": "", "through": [{"net": "not-an-address", "note": ""}]})
check("a bad address is refused", st == 422, r)

st, r = call("PUT", "/api/sites", {"site": "HQ", "through": [{"net": "192.0.2.200", "note": " Hangar  wifi "},
                                                              {"net": "192.0.2.201/32", "note": "Hangar wifi"}]})
check("site and list saved", st == 200 and r["site"] == "HQ"
      and r["through"] == [{"net": "192.0.2.200/32", "note": "Hangar wifi"}, {"net": "192.0.2.201/32", "note": "Hangar wifi"}], r)
t = through()
check("filter: other sites and the list pass through", t == [
    {"name": "Hangar wifi", "subnets": ["192.0.2.200/32", "192.0.2.201/32"]},
    {"name": "East", "subnets": ["203.0.113.0/25"]}, {"name": "Sales", "subnets": ["203.0.113.128/25"]}], t)

# a sign-in at another site is that site's box's business
st, r = call("POST", "/api/logons", {"dc": "DC09", "events": [
    {"t": now, "user": "eastperson", "domain": "CORP", "ip": "203.0.113.20"},
    {"t": now, "user": "hqperson", "domain": "CORP", "ip": "198.51.100.20"}]}, auth, op=plain)
check("sign-ins at other sites are kept too", r.get("used") == 2, r)
r = call("POST", "/api/logons", {"dc": "DC09", "events": [
    {"t": now, "user": "EAST-PC-01$", "domain": "CORP", "ip": "203.0.113.21", "how": "kerberos"}]}, auth, op=plain)[1]
_, dev = call("GET", "/api/devices/203.0.113.21")
check("a computer at another site is still named (its traffic passing through)", r.get("computers") == 1
      and dev.get("auto_name") == "EAST-PC-01", (r, dev.get("auto_name")))
_, u = call("GET", "/api/users")
east = [x for x in u["users"] if x["user"] == "eastperson"]
hq = [x for x in u["users"] if x["user"] == "hqperson"]
check("users list: other sites' people marked with their site, never a policy",
      len(east) == 1 and east[0]["site"] == "East" and east[0]["policy"] is None and hq and hq[0]["site"] is None, (east, hq))

# AD changes: a new subnet follows on its own
st, r = call("POST", "/api/logons", {"dc": "DC09", "events": [], "sites": {**SITES, "East": ["203.0.113.0/25", "192.0.2.64/26"]}},
             auth, op=plain)
for _ in range(50):
    if any(x["name"] == "East" and "192.0.2.64/26" in x["subnets"] for x in through()):
        break
    time.sleep(0.1)
check("a new subnet in AD passes through without a click", any(x["name"] == "East" and "192.0.2.64/26" in x["subnets"]
                                                               for x in through()), through())

# lookups passing through: kept apart in Activity
with open(f"{log_dir}/dns.jsonl", "a") as f:
    f.write(json.dumps({"t": int(time.time()), "client": "203.0.113.20", "server": "192.0.2.1", "group": "East",
                        "name": "through-test.example", "type": "A", "action": "through", "category": None,
                        "answers": []}) + "\n")
time.sleep(1.2)
_, ev = call("GET", "/api/activity/events?site=through-test&limit=10")
check("passing through: hidden by default", ev == [], ev)
_, ev = call("GET", "/api/activity/events?site=through-test&limit=10&through=true")
check("passing through: shown when asked, with its site and who is signed in there",
      len(ev) == 1 and ev[0]["through"] == "East" and ev[0].get("user") == "eastperson", ev)
_, ev = call("GET", "/api/activity/events?action=through&limit=10")
check("passing through only", ev and all(x["action"] == "through" for x in ev), ev[:1])
_, summ = call("GET", "/api/activity/summary?hours=1")
check("not counted in the summary", "through-test.example" not in json.dumps(summ))

st, r = call("PUT", "/api/sites", {"site": "", "through": []})
check("cleared: nothing passes through", st == 200 and through() == [], through())

sys.exit(1 if fails else 0)
