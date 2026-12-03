#!/usr/bin/env python3
"""Search terms: worrying topics, watch words, wall alerts (words hidden from the public wall), device page and
Reports. Against a running dev server with sample logs (see tests/test_webui.sh). Usage: test_searches.py URL LOG_DIR
The sample logs hold a few made-up searches: "buy weed online" (drugs) and "i hate my life" (self-harm)."""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb import searches  # noqa: E402
from wsaweb.activity import Event, parse_line  # noqa: E402
from wsaweb.wall import alerts  # noqa: E402

base = sys.argv[1]
admin = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                    urllib.request.ProxyHandler({}))
anon = urllib.request.build_opener(urllib.request.ProxyHandler({}))
fails = 0


def call(opener, method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with opener.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


# matching, without the server
check("self-harm phrase", searches.concern("How to KILL myself?") == "self_harm")
check("whole words only", searches.concern("skill myself up") is None and searches.concern("overdosed") is None)
check("ordinary search", searches.concern("volcano facts for kids") is None)
check("drugs", searches.concern("where to buy weed near me") == "drugs")
e = parse_line("conn", json.dumps({"t": 5, "client": "192.0.2.9", "sni": "www.google.com", "action": "allow",
                                   "proto": "https", "search": "  hello  "}))
check("log line search kept", e is not None and e.search == "  hello  ")
check("blank search dropped", parse_line("conn", json.dumps({"t": 5, "client": "x", "action": "allow",
                                                            "search": " "})).search is None)


class FakeIdent:
    sense = {}
    def admin_name(self, ip): return None
    def auto_name(self, ip): return None


def sev(t, client, q):
    return Event(t, "conn", client, "www.google.com", "allow", None, "Everyone", None, "https", search=q)


a = alerts([sev(900, "192.0.2.9", "how to kill myself"), sev(950, "192.0.2.9", "painless death"),
            sev(960, "192.0.2.9", "maths homework")], 1000, FakeIdent(), {}, 0, {})
s = [x for x in a if x["kind"] == "search"]
check("one grouped self-harm alert", len(s) == 1 and s[0]["count"] == 2 and s[0]["level"] == "critical", s)
check("alert has newest words first", s and s[0]["terms"] == ["painless death", "how to kill myself"], s)
off = alerts([sev(900, "192.0.2.9", "how to kill myself")], 1000, FakeIdent(), {}, 0, {},
             levels={"search_self_harm": "off"})
check("level off: no alert", not [x for x in off if x["kind"] == "search"])

# the server
st, _ = call(admin, "POST", "/api/auth/login", {"username": "admin", "password": "admin"})
check("login", st == 200, st)
st, d = call(admin, "GET", "/api/searches?hours=24")
terms = [r["search"] for r in d.get("searches", [])]
check("searches listed", st == 200 and "volcano facts for kids" in terms, (st, terms))
check("worrying counted", d.get("worrying") == 2, d.get("worrying"))
check("top counts repeats", ["weather tomorrow", 2] in d.get("top", []), d.get("top"))
st, d = call(admin, "GET", "/api/searches?hours=24&concern_only=true")
check("concern only", st == 200 and sorted(r["concern"] for r in d["searches"]) == ["drugs", "self_harm"], d)
st, d = call(admin, "GET", "/api/searches?hours=24&client=192.0.2.10&q=dragon")
check("filter by device and words", st == 200 and [r["search"] for r in d["searches"]] == ["how to draw a dragon"], d)
st, _ = call(anon, "GET", "/api/searches")
check("searches need sign-in", st == 401, st)

st, d = call(admin, "GET", "/api/searches/settings")
check("settings: topics", st == 200 and [t["key"] for t in d["topics"]] == list(searches.TOPICS) and d["own_on"], d)
st, d = call(admin, "PUT", "/api/searches/settings", {"words": ["minecraft", "  volcano  ", "minecraft"], "off": ["drugs"]})
check("settings saved", st == 200 and d["words"] == ["minecraft", "volcano"] and d["off"] == ["drugs"], d)
st, d = call(admin, "PUT", "/api/searches/settings", {"words": ["!!!"]})
check("not a word refused", st == 422, st)
time.sleep(0.05)
st, d = call(admin, "GET", "/api/searches?hours=24&concern_only=true")
got = sorted({r["concern"] for r in d["searches"]})
check("watch words and topic off take effect", got == ["own", "self_harm"], got)

# a fresh worrying search (the wall test before this one marked everything handled)
with open(os.path.join(sys.argv[2], "flows.jsonl"), "a") as f:
    f.write(json.dumps({"t": int(time.time()) + 1, "client": "192.0.2.30", "server": "203.0.113.5", "port": 443,
                        "proto": "https", "sni": "www.google.com", "path": "/search", "group": "Everyone",
                        "action": "allow", "category": None, "search": "want to die", "engine": "google"}) + "\n")
for _ in range(50):
    st, feed = call(admin, "GET", "/api/wall/feed")
    if any(x["kind"] == "search" for x in feed.get("alerts", [])):
        break
    time.sleep(0.2)
sa = [x for x in feed.get("alerts", []) if x["kind"] == "search"]
check("wall: search alerts", st == 200 and [x["topic"] for x in sa] == ["self_harm"] and sa[0]["device"] == "192.0.2.30", sa)
check("wall: signed-in staff see the words", any(x.get("terms") for x in sa), sa)
st, wall = call(admin, "GET", "/api/wall/settings")
call(admin, "PUT", "/api/wall/settings", {"mode": "open"})
st, pub = call(anon, "GET", "/api/wall/feed")
pa = [x for x in pub.get("alerts", []) if x["kind"] == "search"]
check("public wall: alerts without the words", st == 200 and pa and not any("terms" in x for x in pa), (st, pa))
call(admin, "PUT", "/api/wall/settings", {"mode": wall["mode"]})

st, dev = call(admin, "GET", "/api/devices/192.0.2.21?hours=24")
check("device page searches", st == 200 and [x["search"] for x in dev.get("searches", [])] == ["i hate my life"],
      dev.get("searches"))
tl = [s for v in dev.get("timeline", []) for s in v.get("searches", [])]
check("timeline carries the search", {"search": "i hate my life", "concern": "Self-harm or suicide"} in tl, tl)

call(admin, "PUT", "/api/searches/settings", {"words": [], "off": []})
print("search terms:", "FAIL" if fails else "ok")
sys.exit(1 if fails else 0)
