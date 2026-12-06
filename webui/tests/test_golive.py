#!/usr/bin/env python3
"""Ready to go live? (Getting started): the checks read live from the box. Against a running dev server (see
tests/test_webui.sh), after the backup and setup tests. Usage: test_golive.py URL TMP"""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

base, tmp = sys.argv[1], sys.argv[2]
fails = 0


def session():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                       urllib.request.ProxyHandler({}))


def call(op, method, path, body=None):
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


def get(op):
    st, g = call(op, "GET", "/api/golive")
    return st, g, {c["id"]: c for c in g.get("checks", [])}


check("needs sign-in", call(session(), "GET", "/api/golive")[0] == 401)
ad = session()
call(ad, "POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, g, by = get(ad)
check("every check", st == 200 and list(by) == ["bridge", "ports", "path", "services", "bypass", "security", "clock",
                                                 "backup", "hardware", "mode"], (st, g))
check("each has a state, a title and a detail", all(c["state"] in ("ok", "warn", "bad", "info") and c["title"]
                                                    and c["detail"] for c in by.values()), by)
check("ready means nothing red", g["ready"] == (not any(c["state"] == "bad" for c in by.values())), g)
check("clock in sync", by["clock"]["state"] == "ok" and "Europe/London" in by["clock"]["detail"], by["clock"])
check("threat lists downloaded and blocked", by["security"]["state"] == "ok", by["security"])
check("mode is shown, never red", by["mode"]["state"] == "info", by["mode"])

mal = os.path.join(tmp, "lists", "malware.txt")
old = time.time() - 4 * 86400
os.utime(mal, (old, old))
_, _, by = get(ad)
check("an old threat list is amber", by["security"]["state"] == "warn" and "Malware" in by["security"]["detail"],
      by["security"])
os.rename(mal, mal + ".away")
_, g, by = get(ad)
check("a missing threat list is red", by["security"]["state"] == "bad" and g["ready"] is False, by["security"])
os.rename(mal + ".away", mal)
os.utime(mal, None)

bk = os.path.join(tmp, "root", "var", "lib", "wsa", "backups")
os.makedirs(bk, exist_ok=True)
for f in os.listdir(bk):
    os.unlink(os.path.join(bk, f))
_, _, by = get(ad)
check("a copy downloaded lately counts, even with no backup kept on the box", by["backup"]["state"] == "ok"
      and "Downloaded" in by["backup"]["detail"], by["backup"])
# the downloads were 3 days ago
alog = os.path.join(tmp, "logs", "admin.jsonl")
rows = [json.loads(x) for x in open(alog) if x.strip()]
for r in rows:
    if r.get("action") == "backup":
        r["t"] = int(time.time()) - 3 * 86400
open(alog, "w").write("".join(json.dumps(r) + "\n" for r in rows))
_, _, by = get(ad)
check("no recent backup is amber", by["backup"]["state"] == "warn" and by["backup"]["title"] == "No recent backup", by["backup"])
p = os.path.join(bk, "auto-20261203-020000.tar.gz")
open(p, "wb").close()
_, _, by = get(ad)
check("a recent daily backup and an earlier download", by["backup"]["state"] == "ok", by["backup"])
os.utime(p, (time.time() - 3 * 86400,) * 2)
_, _, by = get(ad)
check("an old daily backup is amber and says the daily backup stopped", by["backup"]["state"] == "warn"
      and "stopped" in by["backup"]["detail"], by["backup"])
os.unlink(p)

# DNS server / watch only (Settings, Network): no bridge checks, the mode's own check instead
mj = os.path.join(tmp, "root", "etc", "wsa", "mode.json")
os.makedirs(os.path.dirname(mj), exist_ok=True)
open(mj, "w").write('{"mode": "dns"}')
_, g, by = get(ad)
check("DNS server mode: its own check, no bridge or bypass lines", "bridge" not in by and "path" not in by
      and "bypass" not in by and by.get("connection", {}).get("title") == "DNS server not answering", list(by))
open(mj, "w").write('{"mode": "watch"}')
_, g, by = get(ad)
check("watch only with no mirror port chosen is red", by.get("connection", {}).get("state") == "bad"
      and by["connection"]["title"] == "No mirror port", by.get("connection"))
st, su = call(ad, "GET", "/api/setup")
check("Getting started knows the mode", su.get("connection") == "watch", su.get("connection"))
os.unlink(mj)
_, g, by = get(ad)
check("in line again: the bridge checks are back", "bridge" in by and "connection" not in by, list(by))

hd = session()
call(hd, "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
check("the help desk can read it", get(hd)[0] == 200)
sys.exit(1 if fails else 0)
