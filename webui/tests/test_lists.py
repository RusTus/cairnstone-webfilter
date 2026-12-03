#!/usr/bin/env python3
"""Category list switches against a running dev server (see tests/test_webui.sh). Usage: test_lists.py URL TMPDIR"""
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb.lists import parse, toggle  # noqa: E402

base, tmp = sys.argv[1], sys.argv[2]
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                     urllib.request.ProxyHandler({}))
fails = 0


def call(method, path, body=None):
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


conf = """# Category lists: <category> <source>.
# Sources: an https:// URL of a plain domain list, or ut1:NAME
malware          https://example.org/malware.txt
# (a note)
phishing         ut1:phishing
phishing         https://example.org/phishing.txt
#adult           ut1:adult
"""
p = parse(conf)
check("parse on/off and sources", p == {"malware": {"enabled": True, "sources": ["https://example.org/malware.txt"]},
      "phishing": {"enabled": True, "sources": ["ut1:phishing", "https://example.org/phishing.txt"]},
      "adult": {"enabled": False, "sources": ["ut1:adult"]}}, p)
t = toggle(conf, "adult", True)
check("turn on", parse(t)["adult"]["enabled"] and "# (a note)" in t and t.count("\n") == conf.count("\n"), t)
t2 = toggle(t, "phishing", False)
check("turn off every line of a category", not parse(t2)["phishing"]["enabled"] and parse(t2)["malware"]["enabled"], t2)
check("off and on again gives the same file", toggle(toggle(conf, "malware", False), "malware", True) == conf)

s, _ = call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
s, d = call("GET", "/api/lists")
cats = {c["category"]: c for c in d.get("categories", [])}
check("list categories", s == 200 and cats["games"]["enabled"] and cats["games"]["downloaded"]
      and not cats["adult"]["enabled"] and cats["adult"]["big"], (s, list(cats)))
s, d = call("PUT", "/api/lists/games", {"enabled": False})
check("turn off removes the list", s == 200 and not os.path.exists(os.path.join(tmp, "lists", "games.txt")), (s, d))
with open(os.path.join(tmp, "lists.conf")) as f:
    check("written to lists.conf", "#games" in f.read())
mem = os.path.join(tmp, "meminfo")  # (WSA_MEMINFO in tests/test_webui.sh)
with open(mem, "w") as f:
    f.write("MemTotal:        2000000 kB\nMemFree:          100000 kB\nMemAvailable:     400000 kB\n")
s, d = call("PUT", "/api/lists/adult", {"enabled": True})
check("a large list is refused when memory is short", s == 409 and "MB of memory free" in d["detail"], (s, d))
s, d = call("PUT", "/api/lists/threats", {"enabled": True, "force": True})
check("... unless asked to anyway", s == 200, (s, d))
os.unlink(mem)
s, d = call("PUT", "/api/lists/adult", {"enabled": True})
check("turn on starts a download", s == 200 and d["download_started"] and os.path.exists(os.path.join(tmp, "lists-started")), d)
s, _ = call("PUT", "/api/lists/nope", {"enabled": True})
check("unknown category refused", s == 404, s)
s, _ = call("PUT", "/api/lists/..%2Fetc", {"enabled": True})
check("odd names refused", s in (404, 422), s)
s, d = call("POST", "/api/lists/update")
check("download now", s == 200, d)
s, d = call("GET", "/api/policy")
check("policy still loads", s == 200, s)
sys.exit(1 if fails else 0)
