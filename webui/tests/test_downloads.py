#!/usr/bin/env python3
"""Download rules: the log's file name, the wall alert, trusted download sites (API and local file), saving rules in a
group. Against a running dev server with sample logs (see tests/test_webui.sh). Usage: test_downloads.py URL LOCAL LOGDIR"""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb.activity import parse_line  # noqa: E402
from wsaweb.alerts import describe  # noqa: E402
from wsaweb.wall import DEFAULT_LEVELS, event_kind  # noqa: E402

base, local, logdir = sys.argv[1], sys.argv[2], sys.argv[3]
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
fails = 0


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


e = parse_line("conn", json.dumps({"t": 5, "client": "192.0.2.9", "port": 443, "proto": "https", "sni": "x.example",
                                   "action": "block", "category": "dl:scripts", "file": "invoice.pdf.js"}))
check("log line keeps the file name", e is not None and e.file == "invoice.pdf.js" and e.category == "dl:scripts")
check("download alert at the download level", event_kind(e, DEFAULT_LEVELS) == ("download", "warning")
      and event_kind(e, {**DEFAULT_LEVELS, "download": "off"}) is None)
text = describe({"kind": "download", "category": "dl:scripts", "device": "192.0.2.9", "name": "PC-9",
                 "site": "x.example", "files": ["invoice.pdf.js"], "count": 1})
check("alert text", text == "Download blocked (Scripts): PC-9 (192.0.2.9) → invoice.pdf.js from x.example", text)
text = describe({"kind": "download", "category": "dl:scripts", "device": "192.0.2.9", "name": "PC-9",
                 "site": "x.example", "files": ["invoice.pdf.js"], "count": 1, "monitored": True})
check("a monitored download is not called blocked",
      text == "Download allowed (monitored) (Scripts): PC-9 (192.0.2.9) → invoice.pdf.js from x.example", text)

check("needs sign-in", call("GET", "/api/downloads")[0] == 401)
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, d = call("GET", "/api/downloads")
sites = {s["site"]: s for s in d.get("sites", [])}
check("kinds and built-in trusted sites", st == 200 and set(d["kinds"]) == {"dl:programs", "dl:scripts", "dl:disk_images",
      "dl:encrypted"} and sites.get("software-download.microsoft.com", {}).get("vendor") == "Microsoft"
      and "github.com" in d["never"], (st, str(d)[:300]))

st, r = call("PUT", "/api/downloads/trusted", {"add": ["https://Downloads.Example-Supplier.com/setup", "github.com"],
                                               "remove": ["cdimage.debian.org"]})
check("a site where anyone uploads needs a second yes", st == 409 and "github.com" in r["detail"], (st, r))
st, r = call("PUT", "/api/downloads/trusted", {"add": ["https://Downloads.Example-Supplier.com/setup"],
                                               "remove": ["cdimage.debian.org", "not-built-in.example"]})
sites = {s["site"]: s for s in r.get("sites", [])}
check("own site added, built-in one taken off", st == 200 and sites.get("downloads.example-supplier.com", {}).get("on")
      and sites["cdimage.debian.org"]["on"] is False, (st, str(r)[:300]))
with open(local) as f:
    check("local file: only the changes", json.load(f) == {"add": ["downloads.example-supplier.com"],
                                                           "remove": ["cdimage.debian.org"]})
st, r = call("PUT", "/api/downloads/trusted", {"add": ["github.com"], "force": True})
check("added anyway when sure, marked risky", st == 200 and any(s["site"] == "github.com" and s["risky"] for s in r["sites"]))
check("bad site refused", call("PUT", "/api/downloads/trusted", {"add": ["not a site"]})[0] == 422)
call("PUT", "/api/downloads/trusted", {"add": [], "remove": []})
st, log = call("GET", "/api/adminlog")
check("changes in the admin log", any(x.get("what") == "trusted-downloads" for x in log.get("rows", [])))

st, pol = call("GET", "/api/policy")
g = pol["groups"][0]
g["block_categories"] = g["block_categories"] + ["dl:programs", "dl:encrypted"]
st, r = call("PUT", "/api/policy", {"version": pol["version"], "groups": pol["groups"]})
check("policy saves download rules", st == 200, r)
st, pol = call("GET", "/api/policy")
g = pol["groups"][0]
check("download rules kept", {"dl:programs", "dl:encrypted"} <= set(g["block_categories"]))
st, r = call("PUT", "/api/policy", {"version": pol["version"], "groups": [dict(g, block_categories=["dl:nope"])] + pol["groups"][1:]})
check("unknown kind refused", st == 422, (st, r))
g["block_categories"] = [c for c in g["block_categories"] if not c.startswith("dl:")]
call("PUT", "/api/policy", {"version": pol["version"], "groups": pol["groups"]})

# (earlier steps may have marked everything handled: a fresh one)
with open(os.path.join(logdir, "flows.jsonl"), "a") as f:
    f.write(json.dumps({"t": int(time.time()), "client": "192.0.2.23", "server": "203.0.113.92", "port": 443,
                        "proto": "https", "sni": "get.tools-example.net", "group": "Everyone", "action": "block",
                        "category": "dl:scripts", "file": "update.hta"}) + "\n")
time.sleep(1.2)
st, feed = call("GET", "/api/wall/feed")
dl = [a for a in feed.get("alerts", []) if a["kind"] == "download"]
check("wall: a download alert with the file", st == 200 and any(a["category"] == "dl:scripts" and a.get("files") == ["update.hta"]
      and a["site"] == "tools-example.net" for a in dl), feed.get("alerts"))
st, ev = call("GET", "/api/activity/events?limit=500")
check("activity shows the file", any(x.get("file") == "Invoice_0412.zip" for x in ev), st)
if len(ev) >= 4:
    st, a = call("GET", "/api/activity/events?limit=2")
    st, b = call("GET", f"/api/activity/events?limit=2&offset=2&until={a[0]['t']}")
    check("activity pages: the second page goes on where the first stopped", [x["t"] for x in ev[2:4]] == [x["t"] for x in b], (ev[:4], b))
    st, c = call("GET", "/api/activity/events?limit=5&until=1")
    check("...and nothing newer than `until`", c == [], c)
sys.exit(1 if fails else 0)
