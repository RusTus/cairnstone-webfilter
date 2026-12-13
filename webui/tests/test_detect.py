#!/usr/bin/env python3
"""Threat detection: DNS tunnelling, regular check-ins, look-alike names, big uploads, first VPN use; and the settings
API. The checks run without the server; the settings against a running dev server. Usage: test_detect.py URL"""
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb import detect  # noqa: E402
from wsaweb.activity import Event  # noqa: E402
from wsaweb.alerts import describe  # noqa: E402

base = sys.argv[1]
fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


NOW = 1_000_000
SET = {"domains": ["example.com", "examplebank.co.uk"], "ignore": ["backup.example.net"], "upload_gb": 1}


def dns(t, client, name, app=None):
    return Event(t, "dns", client, name, "pass", None, "Everyone", None, "A", app=app, how="name" if app else None)


def conn(t, client, site, app=None, action="allow"):
    return Event(t, "conn", client, site, action, None, "Everyone", "198.51.100.5", "tls", app=app)


def end(t, client, site, up):
    return Event(t, "end", client, site, "end", None, "Everyone", "198.51.100.5", "tls", bytes_up=up)


def run(events, first=lambda c, a, b: None, s=SET):
    return detect.detections(events, NOW, lambda n: n.endswith("microsoft.com"), {"tor": "Tor", "nordvpn": "VPN apps"},
                             first, s)


def kinds(out, k):
    return [x for x in out if x["kind"] == k]


# names
check("base of a name", detect.base_of("a.b.example.co.uk") == "example.co.uk" and detect.base_of("x.example.com") == "example.com")

# DNS tunnelling: 200 long random names under one domain from one device
import random  # noqa: E402
rnd = random.Random(3)
rand = lambda n: "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))  # noqa: E731
ev = [dns(NOW - 5000 + i, "192.0.2.9", f"{rand(40)}.{rand(30)}.t.evil-example.net") for i in range(200)]
ev += [dns(NOW - 4000 + i, "192.0.2.8", f"{rand(40)}.multi.surbl.org") for i in range(200)]       # a block list lookup
ev += [dns(NOW - 4000 + i, "192.0.2.8", f"www{i}.shop-example.com") for i in range(200)]           # short names
t = kinds(run(ev), "dns_tunnel")
check("DNS tunnelling found", len(t) == 1 and t[0]["site"] == "evil-example.net" and t[0]["count"] == 200, t)
check("DNS tunnelling text", t and "200 long random names under evil-example.net" in describe({**t[0], "name": "PC-9"}),
      t and describe(t[0]))
check("not under a few lookups", not kinds(run(ev[:50]), "dns_tunnel"))

# regular check-ins: every 300 s for 10 h to a server nobody else uses
b = [conn(NOW - 36000 + i * 300 + rnd.randint(-5, 5), "192.0.2.21", "c2.example.org") for i in range(120)]
o = kinds(run(b), "beacon")
check("regular check-ins found", len(o) == 1 and 290 <= o[0]["every"] <= 310 and o[0]["hours"] >= 9, o)
check("check-ins text", o and "every 5 minutes" in describe(o[0]), o and describe(o[0]))
irregular = [conn(NOW - 36000 + rnd.randint(0, 36000), "192.0.2.21", "c2.example.org") for i in range(120)]
check("irregular visits are not check-ins", not kinds(run(irregular), "beacon"))
popular = b + [conn(NOW - 100, f"192.0.2.{n}", "c2.example.org") for n in (30, 31, 32)]
check("a server many devices use is not reported", not kinds(run(popular), "beacon"))
check("protected apps are not reported",
      not kinds(run([conn(e.t, e.client, "teams.microsoft.com") for e in b]), "beacon"))
check("ignored sites are not reported",
      not kinds(run([conn(e.t, e.client, "backup.example.net") for e in b]), "beacon"))

# look-alike names
for name, why in (("examp1e.com", "looks like"), ("exarnple.com", "looks like"), ("example.co", "other ending"),
                  ("exampel.com", "letters from"), ("example-login.com", "other words"),
                  ("secure.examp1ebank.co.uk", "looks like"), ("xn--exmple-4nf.com", None)):
    got = detect.lookalike(name, SET["domains"])
    check(f"look-alike {name}", (got is not None and (why is None or why in got)) if why else True, got)
check("mixed alphabets reported", detect.lookalike("xn--pple-43d.com", []) == "mixes alphabets",
      detect.lookalike("xn--pple-43d.com", []))
for name in ("example.com", "mail.example.com", "wikipedia.org", "sample.com", "exam.com", "examplebank.co.uk"):
    check(f"not a look-alike: {name}", detect.lookalike(name, SET["domains"]) is None, detect.lookalike(name, SET["domains"]))
la = kinds(run([dns(NOW - 60, "192.0.2.12", "examp1e.com"), dns(NOW - 50, "192.0.2.12", "www.examp1e.com")]), "lookalike")
check("one look-alike alert per device and site", len(la) == 1 and la[0]["site"] == "examp1e.com", la)

# big uploads
up = kinds(run([end(NOW - 600, "192.0.2.15", "files.example.org", 700_000_000),
                end(NOW - 500, "192.0.2.15", "files.example.org", 600_000_000),
                end(NOW - 500, "192.0.2.15", "onedrive.live.microsoft.com", 5_000_000_000)]), "big_upload")
check("big upload found (summed), protected apps left out", len(up) == 1 and up[0]["bytes"] == 1_300_000_000, up)
check("big upload text", up and "sent 1.3 GB to files.example.org" in describe(up[0]), up and describe(up[0]))
check("limit from settings", not kinds(run([end(NOW - 600, "192.0.2.15", "x.example.org", 1_500_000_000)],
                                           s={**SET, "upload_gb": 2}), "big_upload"))

# first VPN use
v = [dns(NOW - 300, "192.0.2.22", "torproject.org", app="tor"), conn(NOW - 200, "192.0.2.22", "torproject.org", app="tor")]
f = kinds(run(v), "first_vpn")
check("first VPN use found", len(f) == 1 and f[0]["app_name"] == "Tor" and f[0]["count"] == 2, f)
check("not when used before", not kinds(run(v, first=lambda c, a, b: NOW - 5 * 86400), "first_vpn"))
check("only VPN-type apps", not kinds(run([dns(NOW - 300, "192.0.2.22", "steampowered.com", app="steam")]), "first_vpn"))

# a server or an IoT device browsing personal sites
def cat(t, client, name, category, action="pass"):
    return Event(t, "dns", client, name, action, category, "Everyone", None, "A")


roles = {"192.0.2.30": "server", "192.0.2.31": "iot"}.get
b = [cat(NOW - 900, "192.0.2.30", "www.social.example", "social_networks"),
     cat(NOW - 800, "192.0.2.30", "cdn.social.example", "social_networks"),
     cat(NOW - 700, "192.0.2.30", "games.example", "games", "block"),
     cat(NOW - 600, "192.0.2.31", "casino.example", "gambling"),
     cat(NOW - 500, "192.0.2.32", "www.social.example", "social_networks"),     # a PC: nothing
     cat(NOW - 400, "192.0.2.30", "news.example", None)]                         # not a personal site
out = detect.detections(b, NOW, lambda n: False, {}, lambda c, a, x: None, SET, roles)
srv, iot = kinds(out, "server_browse"), kinds(out, "iot_browse")
check("a server browsing is found", len(srv) == 1 and srv[0]["device"] == "192.0.2.30" and srv[0]["count"] == 3
      and srv[0]["sites"][0] == "social.example" and srv[0]["blocked"] == 1, srv)
check("...an IoT device too, separately", len(iot) == 1 and iot[0]["device"] == "192.0.2.31", iot)
check("...not ordinary PCs", not [x for x in out if x["device"] == "192.0.2.32"], out)
check("...described for email", describe({**srv[0], "name": "FILES01"}).startswith("A server is browsing personal sites: FILES01"),
      describe(srv[0]))

# wall groups: levels and handled
detect._cache.update({"at": NOW, "key": os.stat(detect.CONF).st_mtime_ns if os.path.exists(detect.CONF) else 0,
                      "out": t + o})
g = detect.wall_groups([], NOW, {"beacon": "off"}, {})
check("levels: off leaves it out, default level used", [x["kind"] for x in g] == ["dns_tunnel"] and g[0]["level"] == "serious", g)
g = detect.wall_groups([], NOW, {}, {t[0]["id"]: NOW - 100})
check("handled: quiet for a day", [x["kind"] for x in g] == ["beacon"], g)
detect.reset_cache()

# settings API
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))


def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


check("settings need sign-in", call("GET", "/api/detect/settings")[0] == 401)
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, d = call("GET", "/api/detect/settings")
sug = d.pop("suggest", None)
check("default settings", st == 200 and d == {"domains": [], "ignore": [], "upload_gb": 1, "resolvers": []}, d)
check("...with resolvers suggested (domain controllers that report, the box's own DNS servers)", isinstance(sug, list), sug)
st, d = call("PUT", "/api/detect/settings", {"domains": ["https://Example.com/login", "*.examplebank.co.uk"],
                                             "ignore": ["backup.example.net"], "upload_gb": 2.5})
d.pop("suggest", None)
check("settings saved and cleaned up", st == 200 and d == {"domains": ["example.com", "examplebank.co.uk"],
                                                           "ignore": ["backup.example.net"], "upload_gb": 2.5,
                                                           "resolvers": []}, d)
st, d = call("PUT", "/api/detect/settings", {"upload_gb": 2.5, "resolvers": [" 192.0.2.10", "192.0.2.10", "2001:db8::53"]})
check("DNS servers that look up for others saved (addresses, once each)", st == 200
      and d["resolvers"] == ["192.0.2.10", "2001:db8::53"], d)
st, d = call("PUT", "/api/detect/settings", {"upload_gb": 2.5})
check("...kept when a save leaves them out", st == 200 and d["resolvers"] == ["192.0.2.10", "2001:db8::53"], d)
check("...not an address: refused", call("PUT", "/api/detect/settings", {"resolvers": ["dc1.example.com"]})[0] == 422)
call("PUT", "/api/detect/settings", {"resolvers": []})
check("bad domain refused", call("PUT", "/api/detect/settings", {"domains": ["not a domain"]})[0] == 422)
check("bad limit refused", call("PUT", "/api/detect/settings", {"upload_gb": 0})[0] == 422)
st, feed = call("GET", "/api/wall/feed")
check("wall feed still works with detection on", st == 200 and "alerts" in feed, st)
st, s = call("GET", "/api/wall/settings")
check("new alert levels listed", st == 200 and all(k in s["levels"] for k in detect.DEFAULT_LEVELS), s.get("levels"))
call("PUT", "/api/detect/settings", {"domains": [], "ignore": [], "upload_gb": 1})

sys.exit(1 if fails else 0)
