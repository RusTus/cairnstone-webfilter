#!/usr/bin/env python3
"""Access requests (see tests/test_webui.sh). Usage: test_requests.py URL TMP FILTER_TOML"""
import http.cookiejar
import json
import os
import sys
import time
import tomllib
import urllib.error
import urllib.request

url, tmp, filt = sys.argv[1:4]
spool = tmp + "/requests"
os.makedirs(spool, exist_ok=True)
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


def drop(name, rec):
    with open(f"{spool}/{name}.json", "w") as f:
        f.write(rec if isinstance(rec, str) else json.dumps(rec))


time.sleep(1.1)  # (after the wall tests marked everything before now as handled)
now = int(time.time())
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
group = call("GET", "/api/policy")[1]["groups"][0]["name"]
drop("1", {"t": now - 1, "client": "192.0.2.11", "site": "games-1.example", "category": "games", "group": group,
           "who": "Pat", "why": "Team-building session"})
drop("2", {"t": now - 30, "client": "192.0.2.11", "site": "games-1.example", "category": "games", "group": group,
           "who": "Pat", "why": "again"})
drop("3", {"t": now, "client": "192.0.2.12", "site": "social_networks-1.example", "category": "social_networks",
           "group": group, "who": "", "why": "Marketing"})
drop("4", {"t": now, "client": "not-an-ip", "site": "x.example", "why": "x"})
drop("5", "not json")
st, r = call("GET", "/api/requests")
check("requests picked up", st == 200 and r["pending"] == 2 and r["enabled"], r)
check("...the same request twice counts once; broken ones are dropped", len(r["items"]) == 2
      and not [n for n in os.listdir(spool) if n.endswith(".json")], (r["items"], os.listdir(spool)))
check("...newest first, with the device's name", r["items"][0]["site"] == "social_networks-1.example"
      and "name" in r["items"][0], r["items"][0])
check("the menu count", call("GET", "/api/requests/count")[1] == {"pending": 2})
feed = call("GET", "/api/wall/feed")[1]
check("pending requests are on the wall screen", sum(a["kind"] == "request" for a in feed["alerts"]) == 2,
      [a["kind"] for a in feed["alerts"]])
rid_pat = next(x["id"] for x in r["items"] if x["who"] == "Pat")
rid_mkt = next(x["id"] for x in r["items"] if x["who"] == "")
check("an unknown decision is refused", call("POST", f"/api/requests/{rid_pat}", {"decision": "maybe"})[0] == 422)
check("an unknown group is refused", call("POST", f"/api/requests/{rid_pat}", {"decision": "allow", "group": "Nobody"})[0] == 404)
st, x = call("POST", f"/api/requests/{rid_pat}", {"decision": "allow"})
check("allow", st == 200 and x["status"] == "allowed" and x["by"] == "admin" and x["allowed_for"] == group, x)
cfg = tomllib.load(open(filt, "rb"))
check("...the site is on the group's Always allow list", "games-1.example" in next(
    g for g in cfg["group"] if g["name"] == group)["allow"])
check("answering twice is refused", call("POST", f"/api/requests/{rid_pat}", {"decision": "decline"})[0] == 409)
st, x = call("POST", f"/api/requests/{rid_mkt}", {"decision": "decline", "note": "Use the work account"})
check("decline", st == 200 and x["status"] == "declined", x)
check("nothing left waiting", call("GET", "/api/requests/count")[1]["pending"] == 0)
# a site that sends people elsewhere (seen by the filter): offered with the request, allowed with it on request
drop("6", {"t": now, "client": "192.0.2.13", "site": "www.poker.example", "category": "gambling", "group": group,
           "who": "", "why": "Client site", "from": "ads.example"})
r = call("GET", "/api/requests")[1]
x = next(i for i in r["items"] if i["site"] == "www.poker.example")
check("a request says where it sends people, and where it came from", x["redirects"] == ["cards.example"]
      and x["from"] == "ads.example", x)
check("...and what its pages needed that was blocked", x.get("needs") == ["chips-cdn.example"], x)
check("only the sites it sends people to can be allowed with it",
      call("POST", f"/api/requests/{x['id']}", {"decision": "allow", "also": ["other.example"]})[0] == 422)
st, y = call("POST", f"/api/requests/{x['id']}", {"decision": "allow", "span": "1h", "also": ["cards.example", "chips-cdn.example"]})
allow = next(g for g in tomllib.load(open(filt, "rb"))["group"] if g["name"] == group)["allow"]
check("...allowed together, for the same time", st == 200 and y["also"] == ["cards.example", "chips-cdn.example"] and y["until"]
      and "poker.example" in allow and "cards.example" in allow and "chips-cdn.example" in allow, (st, y, allow))
for site in ("poker.example", "cards.example", "chips-cdn.example"):  # (leave the for-a-while list as the next tests expect it)
    check(f"...ending {site} works", call("POST", "/api/allow-temp", {"group": group, "site": site, "action": "end"})[0] == 200)
check("...or on the wall screen", not [a for a in call("GET", "/api/wall/feed")[1]["alerts"] if a["kind"] == "request"])
# several at once, and always decline
now = int(time.time())
for i, (ip, site) in enumerate([("192.0.2.21", "quiz-a.example"), ("192.0.2.22", "quiz-a.example"),
                                ("192.0.2.23", "quiz-b.example"), ("192.0.2.24", "chat-c.example"),
                                ("192.0.2.25", "chat-c.example")]):
    drop(f"b{i}", {"t": now - i, "client": ip, "site": site, "category": "games", "group": group, "who": "", "why": "x"})
items = call("GET", "/api/requests")[1]["items"]
pend = {(x["client"], x["site"]): x["id"] for x in items if x["status"] == "pending"}
st, r = call("POST", "/api/requests/bulk", {"ids": [pend[("192.0.2.21", "quiz-a.example")], pend[("192.0.2.23", "quiz-b.example")]],
                                            "decision": "allow", "span": "1h", "same_site": True})
allow = next(g for g in tomllib.load(open(filt, "rb"))["group"] if g["name"] == group)["allow"]
check("several allowed at once, with the other waiting requests for those sites", st == 200 and r["answered"] == 3
      and r["sites"] == ["quiz-a.example", "quiz-b.example"] and "quiz-a.example" in allow and "quiz-b.example" in allow, (st, r))
st, r = call("POST", "/api/requests/bulk", {"ids": [pend[("192.0.2.24", "chat-c.example")]], "decision": "decline",
                                            "same_site": True, "remember": True})
check("declined, and declined from now on", st == 200 and r["answered"] == 2
      and call("GET", "/api/requests")[1]["auto_decline"] == ["chat-c.example"], (st, r))
check("...the block page is told (no form for it)", json.load(open(tmp + "/requests.json")).get("auto_decline") == ["chat-c.example"])
drop("b9", {"t": now, "client": "192.0.2.26", "site": "chat-c.example", "category": "games", "group": group, "who": "", "why": "x"})
x = next(i for i in call("GET", "/api/requests")[1]["items"] if i["client"] == "192.0.2.26")
check("...a new request for it is declined at once", x["status"] == "declined" and x["by"] == "Always decline", x)
check("answered ones cannot be answered again", call("POST", "/api/requests/bulk", {"ids": [x["id"]], "decision": "allow"})[0] == 409)
for site in ("quiz-a.example", "quiz-b.example"):
    call("POST", "/api/allow-temp", {"group": group, "site": site, "action": "end"})
st, r = call("PUT", "/api/requests/auto-decline", {"sites": []})
check("removed from Always decline", st == 200 and r["auto_decline"] == [], r)
st, x = call("PUT", "/api/requests/settings", {"enabled": False})
conf = tmp + "/requests.json"
cj = json.load(open(conf))
check("an admin's sign-in noted how admins reach the box (the block page's allow link)",
      cj.get("admin_url", "").startswith("https://127.0.0.1"), cj)
check("turn the form off", st == 200 and cj.get("enabled") is False
      and oct(os.stat(conf).st_mode & 0o777) == "0o644" and call("GET", "/api/requests")[1]["enabled"] is False)
call("PUT", "/api/requests/settings", {"enabled": True})
log = open(tmp + "/logs/admin.jsonl").read()
check("answers are in the admin log", '"action": "request"' in log and '"what": "allow"' in log and '"what": "decline"' in log)
sys.exit(1 if fails else 0)
