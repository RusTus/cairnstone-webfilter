#!/usr/bin/env python3
"""Policy API test against a running dev server (see tests/test_webui.sh). Usage: test_policy.py URL FILTER_TOML"""
import http.cookiejar
import json
import os
import sys
import tomllib
import urllib.error
import urllib.request

base, filter_path = sys.argv[1], sys.argv[2]
jar = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                  urllib.request.ProxyHandler({}))
fails = 0


def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with jar.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, p = call("GET", "/api/policy")
check("read policy", st == 200 and p["groups"][0]["name"] == "Everyone", p)
cats = {c["category"]: c for c in p["categories"]}
check("categories listed with download state", cats["gambling"]["downloaded"] and not cats["threats"]["downloaded"], cats)

g = p["groups"][0]
g["block_categories"].append("gambling")
g["deny"] = ["https://www.Facebook.com/some/page", "*.tiktok.com"]
g["allow"] = ["debian.org"]
guests = dict(g, name="Guests", subnets=["10.0.50.0/24"], block_categories=["malware", "games"], safe_search=True)
body = {"version": p["version"], "groups": [g, guests]}
st, r = call("PUT", "/api/policy", body)
check("save", st == 200, r)
with open(filter_path, "rb") as f:
    cfg = tomllib.load(f)
saved = {x["name"]: x for x in cfg["group"]}
check("saved file has both groups", set(saved) == {"Everyone", "Guests"}, saved.keys())
check("site names cleaned", saved["Everyone"]["deny"] == ["facebook.com", "tiktok.com"], saved["Everyone"]["deny"])
check("category saved", "gambling" in saved["Everyone"]["block_categories"])
check("other settings kept", cfg["block_ipv4"] and len(cfg["list"]) >= 10)
check("backup kept", os.path.exists(filter_path + ".bak"))

st, r = call("PUT", "/api/policy", body)
check("stale version refused", st == 409, (st, r))

st, p = call("GET", "/api/policy")
for bad, what in ((dict(guests, subnets=["10.0.500.0/24"]), "bad subnet"),
                  (dict(guests, deny=["not a site!"]), "bad site name"),
                  (dict(guests, block_categories=["nonsense"]), "unknown category"),
                  (dict(guests, name="Everyone"), "duplicate group name"),
                  (dict(guests, quic="maybe"), "bad QUIC value")):
    st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [p["groups"][0], bad]})
    check(f"{what} refused", st == 422 and isinstance(r.get("detail"), (str, list)), (st, r))
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [p["groups"][0], dict(guests, subnets=["IT-PC7"])]})
check("a device name typed as an address points to Device names", st == 422 and "Device names" in str(r.get("detail")), r)
st, p2 = call("GET", "/api/policy")
check("refused saves change nothing", p2["version"] == p["version"])

st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [p["groups"][0]]})
check("remove a group", st == 200 and [x["name"] for x in call("GET", "/api/policy")[1]["groups"]] == ["Everyone"], r)
log = os.path.join(os.environ["WSA_LOG_DIR"], "admin.jsonl")
with open(log) as f:
    entries = [e for e in map(json.loads, f) if e.get("what") == "policy"]
check("changes in admin log", len(entries) == 2 and entries[0]["user"] == "admin"
      and any(c.get("setting") == "deny" for c in entries[0]["changes"])
      and [{k: c[k] for k in ("group", "change")} for c in entries[1]["changes"]] == [{"group": "Guests", "change": "removed"}]
      and entries[1]["changes"][0]["was"]["subnets"] == ["10.0.50.0/24"], entries)
# the main switch: Audit only or Live ("block")
st, r = call("GET", "/api/policy/mode")
check("block by default", st == 200 and r["mode"] == "block", r)
_, before = call("GET", "/api/policy")
st, r = call("PUT", "/api/policy/mode", {"mode": "audit"})
check("audit only; the version leaves the mode out (a page loaded before can still save)", st == 200
      and r["mode"] == "audit" and r["version"] == before["version"], r)
with open(sys.argv[2], "rb") as f:
    cfg = tomllib.load(f)
check("audit = true in the filter settings, groups kept", cfg.get("audit") is True and "warn" not in cfg
      and [g["name"] for g in cfg["group"]] == [g["name"] for g in before["groups"]], cfg.get("audit"))
_, p3 = call("GET", "/api/policy")
check("policy shows the mode", p3["mode"] == "audit" and p3["version"] == r["version"])
st, _ = call("PUT", "/api/policy", {"version": p3["version"], "groups": p3["groups"]})
_, p4 = call("GET", "/api/policy")
check("a policy save keeps the mode", st == 200 and p4["mode"] == "audit")
st, _ = call("PUT", "/api/policy", {"version": before["version"], "groups": before["groups"]})
check("a save from a page loaded before the mode switch works and keeps the mode", st == 200
      and call("GET", "/api/policy")[1]["mode"] == "audit", st)
check("no box-wide warn mode any more", call("PUT", "/api/policy/mode", {"mode": "warn"})[0] == 422)
check("unknown mode refused", call("PUT", "/api/policy/mode", {"mode": "maybe"})[0] == 422)
st, r = call("PUT", "/api/policy/mode", {"mode": "block"})
with open(sys.argv[2], "rb") as f:
    cfg = tomllib.load(f)
check("block again", st == 200 and r["mode"] == "block" and "audit" not in cfg and "warn" not in cfg)
with open(os.path.join(os.environ["WSA_LOG_DIR"], "admin.jsonl")) as f:
    ent = [json.loads(x) for x in f if '"what": "mode"' in x]
check("switch in admin log", [e["mode"] for e in ent] == ["audit", "block"], ent)
# schedules: rules by time of day, written as [[group.schedule]] and checked by the filter
st, p = call("GET", "/api/policy")
g = p["groups"][0]
check("no schedules yet", g["schedule"] == [], g)
lunch = {"name": "Lunch", "days": ["fri", "Mon"], "from": "12:00", "to": "13:00", "allow_categories": ["games"]}
allday = {"name": "All day", "days": ["sat"], "from": "00:00", "to": "00:00", "block_categories": ["games"]}
night = {"name": "Night", "days": [], "from": "22:00", "to": "6:30", "block_categories": ["gambling", "games"]}
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [dict(g, schedule=[lunch, night, allday])]})
check("save schedules", st == 200, r)
with open(filter_path, "rb") as f:
    sch = tomllib.load(f)["group"][0].get("schedule", [])
check("schedules in the file", [s["name"] for s in sch] == ["Lunch", "Night", "All day"] and sch[0]["days"] == ["mon", "fri"]
      and sch[1]["to"] == "06:30" and sch[1]["block_categories"] == ["gambling", "games"], sch)
st, p = call("GET", "/api/policy")
check("schedules read back", p["groups"][0]["schedule"][0]["from"] == "12:00", p["groups"][0]["schedule"])
for bad, what in ((dict(lunch, to="25:00"), "bad time"),
                  (dict(lunch, days=["someday"]), "bad day"),
                  (dict(lunch, allow_categories=["malware"]), "allowing a security category"),
                  (dict(lunch, allow_categories=[]), "a schedule that does nothing"),
                  (dict(lunch, block_categories=["nonsense"]), "unknown category in a schedule")):
    st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [dict(p["groups"][0], schedule=[bad])]})
    check(f"schedule: {what} refused", st == 422, (st, r))
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [dict(p["groups"][0], schedule=[])]})
with open(filter_path, "rb") as f:
    check("schedules removed", st == 200 and "schedule" not in tomllib.load(f)["group"][0], r)

# a category's own action, and Audit keeping the categories set by hand
st, p = call("GET", "/api/policy")
g0 = p["groups"][0]
acts = ["gambling=warn", "games=monitor", "gambling=block"]
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [dict(g0, category_actions=acts)]})
with open(filter_path, "rb") as f:
    got = tomllib.load(f)["group"][0].get("category_actions")
check("category actions saved (the last one for a category wins)", st == 200 and got == ["gambling=block", "games=monitor"], (st, r, got))
st, p = call("GET", "/api/policy")
check("...and read back", p["groups"][0]["category_actions"] == ["gambling=block", "games=monitor"], p["groups"][0])
for bad, what in ((["malware=warn"], "a security category"), (["gambling=maybe"], "an unknown action"),
                  (["nonsense=warn"], "an unknown category")):
    st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [dict(p["groups"][0], category_actions=bad)]})
    check(f"category action: {what} refused", st == 422, (st, r))
v = p["version"]
st, r = call("PUT", "/api/policy/mode", {"mode": "audit"})
with open(filter_path, "rb") as f:
    cfg = tomllib.load(f)
check("Audit only: no separate switch for the categories set by hand (they always override)",
      st == 200 and cfg.get("audit") is True and "audit_overrides" not in cfg and r["version"] == v, (st, r))
call("PUT", "/api/policy/mode", {"mode": "block"})
# Audit only for one group
st, p = call("GET", "/api/policy")
check("a group is not Audit only by default", p["groups"][0]["audit"] is False, p["groups"][0])
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [dict(p["groups"][0], audit=True)]})
with open(filter_path, "rb") as f:
    cfg = tomllib.load(f)
check("a group's own Audit only is saved", st == 200 and cfg["group"][0].get("audit") is True and "audit" not in cfg, (st, r))
st, p = call("GET", "/api/policy")
check("...read back", p["groups"][0]["audit"] is True and p["mode"] == "block", p["groups"][0])
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [dict(p["groups"][0], audit=False)]})
with open(filter_path, "rb") as f:
    check("...and off again (not written)", st == 200 and "audit" not in tomllib.load(f)["group"][0], r)
st, p = call("GET", "/api/policy")
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [dict(p["groups"][0], category_actions=[])]})
check("(actions removed)", st == 200, r)

st, p = call("GET", "/api/policy")
check("allow list only is off by default", p["groups"][0]["allow_only"] is False, p["groups"][0])
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [dict(p["groups"][0], allow_only=True)]})
with open(filter_path, "rb") as f:
    got = tomllib.load(f)["group"][0].get("allow_only")
check("allow list only saved", st == 200 and got is True, (st, r, got))
st, p = call("GET", "/api/policy")
st, r = call("PUT", "/api/policy", {"version": p["version"], "groups": [dict(p["groups"][0], allow_only=False)]})
with open(filter_path, "rb") as f:
    got = tomllib.load(f)["group"][0]
check("...and off again (left out of the file)", st == 200 and "allow_only" not in got, got)
sys.exit(1 if fails else 0)
