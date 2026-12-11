#!/usr/bin/env python3
"""Wall screen test against a running dev server with sample logs (see tests/test_webui.sh). Usage: test_wall.py URL
The server's session cookie must already be signed in through this test's own login."""
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb.activity import Event  # noqa: E402
from wsaweb.wall import alerts  # noqa: E402

base = sys.argv[1]
admin = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                    urllib.request.ProxyHandler({}))
anon = urllib.request.build_opener(urllib.request.ProxyHandler({}))
fails = 0


def call(opener, method, path, body=None, headers=None):
    h = {"X-WSA": "1", "Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(base + path, method=method, headers=h,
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


# grouping and levels, without the server
class FakeIdent:
    sense = {"00:00:5e:00:53:99": {"first": 990, "ips": {"192.0.2.77": 995}, "kind": "Tablet", "maker": "Example"}}

    def admin_name(self, ip): return "Front desk" if ip == "192.0.2.5" else None
    def auto_name(self, ip): return None


def ev(t, client, site, cat, action="block"):
    return Event(t, "dns", client, site, action, cat, "Everyone", None, "A")


evs = [ev(900, "192.0.2.5", "a.bad.example", "malware"), ev(950, "192.0.2.5", "b.bad.example", "malware"),
       ev(960, "192.0.2.6", "adult.example", "adult"), ev(970, "192.0.2.7", "vpn.example", "vpn"),
       ev(980, "192.0.2.8", "casino.example", "gambling"), ev(985, "192.0.2.8", "fine.example", None, "pass")]
box = {"services": {"wsa-dns": "failed", "wsa-web": "active"}, "guard": {"mode": "inline"},
       "lists": [{"category": "malware", "updated": 1000 - 4 * 86400}]}
a = alerts(evs, 1000, FakeIdent(), {}, 0, box)
kinds = [x["kind"] for x in a]
check("alert kinds and order", kinds == ["service", "security", "adult", "lists_old", "bypass", "new_device"], kinds)
low = alerts(evs, 1000, FakeIdent(), {}, 0, {**box, "memory": {"total_mb": 2000, "available_mb": 80}})
check("low memory is a critical box alert", any(x["kind"] == "memory" and x["level"] == "critical" for x in low))
ok = alerts(evs, 1000, FakeIdent(), {}, 0, {**box, "memory": {"total_mb": 2000, "available_mb": 900}})
check("enough memory: no alert", not any(x["kind"] == "memory" for x in ok))
hi = alerts(evs, 1000, FakeIdent(), {}, 0, {**box, "files": {"open": 830, "limit": 1024, "sockets": 820}})
check("filter short of open files: a serious alert", any(x["kind"] == "files" and x["level"] == "serious" and x["open"] == 830
                                                         for x in hi), hi)
fine = alerts(evs, 1000, FakeIdent(), {}, 0, {**box, "files": {"open": 339, "limit": 1024, "sockets": 331}})
check("files in hand: no alert", not any(x["kind"] == "files" for x in fine))
import tempfile  # noqa: E402
from wsaweb import alerts as alerts_mod, status as status_mod  # noqa: E402
check("files alert described", "830 of 1024" in alerts_mod.describe([x for x in hi if x["kind"] == "files"][0]))
with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
    json.dump({"t": 1000, "open": 900, "sockets": 880, "limit": 1000, "bridge_conns": 440, "proxy_conns": 0}, f)
status_mod.DNS_FDS = f.name
fd = status_mod.files(1010)
check("open files read", fd and fd["pct"] == 90.0 and fd["bridge_conns"] == 440 and fd["high"] == 80, fd)
check("stale open-files count ignored", status_mod.files(1200) is None)
os.unlink(f.name)
check("no count: nothing shown", status_mod.files(1010) is None)
sec = a[1]
check("repeats grouped by device and site", sec["count"] == 2 and sec["site"] == "bad.example" and sec["name"] == "Front desk", sec)
check("ordinary blocks are not alerts", "gambling" not in [x.get("category") for x in a])
b = alerts(evs, 1000, FakeIdent(), {sec["id"]: 999}, 0, box)
check("handled alert hidden", sec["id"] not in [x["id"] for x in b])
c = alerts(evs + [ev(1000, "192.0.2.5", "c.bad.example", "malware")], 1000, FakeIdent(), {sec["id"]: 999}, 0, box)
check("comes back when it happens again", sec["id"] in [x["id"] for x in c])
d = alerts(evs, 1000, FakeIdent(), {}, 999, box)
check("mark all handled keeps box problems", [x["kind"] for x in d] == ["service", "lists_old"], [x["kind"] for x in d])

fl = alerts([], 1000, FakeIdent(), {}, 0, {"switches": {"hour": 4, "day": 9, "flap_hour": 3, "recent": [
    {"t": 990, "mode": "bypass", "reason": "heartbeat is 11s old", "hold": 300}]}})
fa = next((x for x in fl if x["kind"] == "flapping"), {})
check("flapping relays are a serious box alert, with the reason and the hold", fa.get("level") == "serious"
      and fa.get("count") == 4 and fa.get("reason") == "heartbeat is 11s old" and fa.get("hold") == 300 and fa.get("box"), fl)
calm = alerts([], 1000, FakeIdent(), {}, 0, {"switches": {"hour": 2, "day": 2, "flap_hour": 3, "recent": []}})
check("a couple of switches: no alert", not any(x["kind"] == "flapping" for x in calm))
from wsaweb.alerts import describe  # noqa: E402
check("the flapping alert reads well", "4 drops to bypass in the last hour" in describe(fa) and "5 min" in describe(fa), describe(fa))
import tempfile, time as _t  # noqa: E401,E402
from wsaweb import status as _st  # noqa: E402
with tempfile.TemporaryDirectory() as td:
    _st.SWITCH_LOG = td + "/guard-switches.jsonl"
    now = int(_t.time())
    with open(_st.SWITCH_LOG, "w") as f:
        for t, m in [(now - 8 * 86400, "bypass"), (now - 2 * 86400, "bypass"), (now - 7200, "bypass"), (now - 7190, "inline"),
                     (now - 600, "bypass"), (now - 590, "inline")]:
            f.write(json.dumps({"t": t, "mode": m, "reason": "r", "hold": 0}) + "\n")
        f.write("not json\n")
    sw = _st.switches(now)
    check("switch counts: last hour, day, week", (sw["hour"], sw["day"], sw["week"], sw["switches"]) == (1, 2, 3, 5), sw)
    check("newest switch first", sw["recent"][0]["t"] == now - 590 and sw["recent"][0]["mode"] == "inline", sw["recent"][:2])

lv = {"malware": "critical", "adult": "off", "gambling": "warning", "new_device": "off"}
e = alerts(evs, 1000, FakeIdent(), {}, 0, {}, lv)
check("levels: chosen categories alert, others stay quiet",
      sorted(x["category"] for x in e) == ["gambling", "malware"] and next(x for x in e if x["category"] == "gambling")["level"] == "warning",
      [(x["kind"], x.get("category"), x["level"]) for x in e])

f = alerts([ev(990, "192.0.2.5", "x.bad.example", "malware", "audit")], 1000, FakeIdent(), {}, 0, {"mode": "audit"})
check("audit only: would-be blocks alert, marked, plus a box notice",
      [(x["kind"], x.get("audit")) for x in f][:2] == [("security", True), ("audit", None)], f)

g = alerts([ev(980, "192.0.2.5", "www.casino.example", "gambling", "warn"),
            ev(990, "192.0.2.5", "www.casino.example", "gambling", "continue")], 1000, FakeIdent(), {}, 0, {},
           {"gambling": "warning"})
check("set to Warn: a warning, then Continue, is one alert marked continued",
      [(x["kind"], x.get("warned"), x.get("continued"), x["count"]) for x in g if x["kind"] == "blocked"]
      == [("blocked", True, True, 2)], g)

# the API
check("page is public", anon.open(base + "/wall").status == 200)
s, d = call(anon, "GET", "/api/wall/feed")
check("off by default", s == 403 and d["detail"] == "off", (s, d))
s, _ = call(anon, "GET", "/api/wall/settings")
check("settings need sign-in", s == 401, s)
s, _ = call(admin, "POST", "/api/auth/login", {"username": "admin", "password": "admin"})
check("login", s == 200, s)
s, d = call(admin, "GET", "/api/wall/feed")
check("admins always see it", s == 200 and "alerts" in d and "stats" in d, s)
s, st = call(admin, "PUT", "/api/wall/settings", {"mode": "key"})
key = st.get("key", "")
check("key mode", s == 200 and st["mode"] == "key" and len(key) >= 20, st)
s, d = call(anon, "GET", "/api/wall/feed")
check("no key refused", s == 403 and d["detail"] == "key", (s, d))
s, _ = call(anon, "GET", "/api/wall/feed", headers={"X-Wall-Key": key + "x"})
check("wrong key refused", s == 403, s)
s, d = call(anon, "GET", "/api/wall/feed", headers={"X-Wall-Key": key})
check("right key works", s == 200 and d["alerts"], (s, len(d.get("alerts", []))))
s, _ = call(anon, "POST", "/api/wall/handled", {}, headers={"X-Wall-Key": key})
check("the key cannot change anything", s == 401, s)
s, st2 = call(admin, "POST", "/api/wall/key")
check("new key", s == 200 and st2["key"] != key, st2)
s, _ = call(anon, "GET", "/api/wall/feed", headers={"X-Wall-Key": key})
check("old key stops working", s == 403, s)
s, d24 = call(admin, "GET", "/api/wall/feed")
s, k = call(admin, "PUT", "/api/wall/keep", {"hours": 1})
s, d1 = call(admin, "GET", "/api/wall/feed")
check("keep alerts up 1 hour: only those seen in the last hour stay (box problems too)", k["keep_hours"] == 1 and d1["keep_hours"] == 1
      and all(a.get("box") or d1["time"] - a["last"] <= 3600 for a in d1["alerts"])
      and len(d1["alerts"]) <= len(d24["alerts"]), (len(d1["alerts"]), len(d24["alerts"])))
s, _ = call(admin, "PUT", "/api/wall/keep", {"hours": 3})
check("...a choice not on the list is refused", s == 422, s)
call(admin, "PUT", "/api/wall/keep", {"hours": 24})
first = d["alerts"][0]["id"] if not d["alerts"][0].get("box") else next(x["id"] for x in d["alerts"] if not x.get("box"))
s, _ = call(admin, "POST", "/api/wall/handled", {"id": first})
s, d = call(admin, "GET", "/api/wall/feed")
check("handled alert gone", first not in [x["id"] for x in d["alerts"]])
s, _ = call(admin, "POST", "/api/wall/handled", {})
s, d = call(admin, "GET", "/api/wall/feed")
check("mark all handled", all(x.get("box") for x in d["alerts"]), [x["kind"] for x in d["alerts"]])
s, _ = call(admin, "PUT", "/api/wall/settings", {"mode": "open"})
s, d = call(anon, "GET", "/api/wall/feed")
check("open to anyone", s == 200, s)
s, _ = call(admin, "PUT", "/api/wall/settings", {"mode": "everyone!"})
check("unknown mode refused", s == 422, s)
s, st = call(admin, "PUT", "/api/wall/levels", {"levels": {"gambling": "serious", "adult": "off"}})
check("set alert levels", s == 200 and st["levels"]["gambling"] == "serious" and st["levels"]["adult"] == "off"
      and st["levels"]["malware"] == "critical", st)
s, _ = call(admin, "PUT", "/api/wall/levels", {"levels": {"gambling": "loud"}})
check("unknown level refused", s == 422, s)
call(admin, "POST", "/api/wall/handled", {"id": None})
s, d = call(admin, "GET", "/api/wall/feed")
s, _ = call(admin, "PUT", "/api/wall/settings", {"mode": "off"})
s, _ = call(anon, "GET", "/api/wall/feed")
check("off again", s == 403, s)
sys.exit(1 if fails else 0)
