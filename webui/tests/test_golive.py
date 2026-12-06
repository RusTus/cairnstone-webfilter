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

# what blocking would stop, per policy group
now = int(time.time())
rows = [("192.0.2.31", "games.example", "games", "Everyone"), ("192.0.2.32", "games.example", "games", "Everyone"),
        ("192.0.2.31", "games.example", "games", "Everyone"), ("192.0.2.33", "chat.example", "chat", "Everyone"),
        ("192.0.2.34", "bad-thing.example", "malware", "Staff"), ("192.0.2.35", "fine.example", None, "Staff")]
with open(os.path.join(tmp, "logs", "dns.jsonl"), "a") as f:
    for c, n, cat, grp in rows:
        f.write(json.dumps({"t": now, "client": c, "server": "192.0.2.1", "group": grp, "name": n, "type": "A",
                            "action": "pass" if n == "fine.example" else "audit", "category": cat}) + "\n")
for _ in range(30):
    st, w = call(ad, "GET", "/api/golive/would?hours=1")
    if any(g["group"] == "Staff" for g in w.get("groups", [])):
        break
    time.sleep(0.3)
gr = {g["group"]: g for g in w.get("groups", [])}
ev = gr.get("Everyone", {})
check("would block: grouped by policy group", st == 200 and set(gr) >= {"Everyone", "Staff"}, (st, w))
check("...most devices first, with counts", ev.get("sites", [{}])[0].get("site") == "games.example"
      and ev["sites"][0]["devices"] == 2 and ev["sites"][0]["count"] == 3 and ev["sites"][0]["category"] == "games"
      and "chat.example" in [x["site"] for x in ev["sites"]], ev)
check("...allowed lookups are not counted", all(x["site"] != "fine.example" for x in gr["Staff"]["sites"]), gr["Staff"])
check("...threat sites are marked", gr["Staff"]["sites"][0]["threat"] is True, gr["Staff"])
st, r = call(ad, "POST", "/api/golive/allow", {"group": "Everyone", "site": "games.example"})
_, pol = call(ad, "GET", "/api/policy")
every = next(g for g in pol["groups"] if g["name"] == "Everyone")
check("Allow puts the site on the group's allow list", st == 200 and "games.example" in every["allow"], (st, r, every["allow"]))
st, r = call(ad, "POST", "/api/golive/allow", {"group": "Staff", "site": "bad-thing.example"})
check("a malware site is not allowed from here", st == 409, (st, r))
st, r = call(ad, "POST", "/api/golive/allow", {"group": "Nobody", "site": "chat.example"})
check("an unknown group is refused", st == 404, (st, r))
every["allow"] = [x for x in every["allow"] if x != "games.example"]
st, r = call(ad, "PUT", "/api/policy", {"version": pol["version"], "groups": pol["groups"]})
check("(put the policy back)", st == 200, (st, r))

hd = session()
call(hd, "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
check("the help desk can read it", get(hd)[0] == 200)
check("the help desk cannot allow from here",
      call(hd, "POST", "/api/golive/allow", {"group": "Everyone", "site": "chat.example"})[0] == 403)
sys.exit(1 if fails else 0)
