#!/usr/bin/env python3
"""Blocking while away (awayblock.py) on the away listener: the laptop's group's rules (the group it was last seen in,
in the office), the away filter (built in the background, sent only when it changed), the box's own answer for a site
the filter matched, and Request access from away. In-process, no server.
Usage: test_awayblock.py"""
import asyncio
import json
import os
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
os.makedirs(tmp + "/state"), os.makedirs(tmp + "/logs")
with open(tmp + "/filter.toml", "w") as f:
    f.write('''warn_minutes = 15
[[list]]
category = "games"
path = "/nonexistent/games.txt"
[[group]]
name = "Office"
subnets = ["10.0.0.0/8"]
block_categories = ["malware", "adult"]
[[group]]
name = "Laptops"
subnets = ["10.1.2.0/24"]
block_categories = ["malware", "adult", "gambling"]
allow = ["casino.example/lessons", "news.example"]
deny = ["bad.example"]
category_actions = ["gambling=warn", "malware=warn"]
safe_search = true
[[group.schedule]]
name = "Working hours"
days = ["mon", "tue", "wed", "thu", "fri"]
from = "09:00"
to = "17:00"
block_categories = ["games"]
''')
os.environ.update(WSA_LANGUAGE=tmp + "/language.json", WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1", WSA_FILTER=tmp + "/filter.toml",
                  WSA_DNS_BIN=os.path.join(here, "fake_wsa_dns.py"), WSA_REQUESTS_DIR=tmp + "/spool",
                  WSA_REQUESTS_CONF=tmp + "/requests.json", WSA_BRANDING=tmp + "/branding.json")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402

from wsaweb import away, awayblock, explain, extension, requests  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


OUT = "192.0.2.77"   # a public address (a home connection)
extension.is_away = lambda ip: ip == OUT
asked: list = []


def fake_socket(line):
    asked.append(line)
    parts = line.split()
    if parts[0] == "explain":
        return {"group": "Laptops" if parts[1].startswith("10.1.2.") else "Office", "verdict": "allow", "steps": []}
    if parts[0] == "explain-all":
        site = parts[1]
        v = "warn" if site == "site6.example" else "allow"
        return {"name": site, "groups": [{"group": "Office", "verdict": "block", "category": "adult"},
                                         {"group": "Laptops", "verdict": v, "category": "gambling" if v == "warn" else None}]}
    return {}


explain._socket = fake_socket
TOKEN = "shared-token-from-group-policy"
conf = {"enabled": True, "token": TOKEN, "box": "https://filter.example.com:8443", "away": "https://filter.example.com:8444",
        "away_report": "always", "away_block": True}
extension._save(conf)


async def req(ip, method, path, body=None, headers=None, app=None):
    tr = httpx.ASGITransport(app=app or away.app, client=(ip, 40000))
    async with httpx.AsyncClient(transport=tr, base_url="https://filter.example.com:8444") as c:
        r = await c.request(method, path, json=body, headers=headers or {})
        try:
            return r.status_code, r.json(), r
        except ValueError:
            return r.status_code, r.content, r


def run(*a, **k):
    return asyncio.run(req(*a, **k))


INST = "6f1c2d3e-0000-4000-8000-000000000002"
st, r, _ = run("10.1.2.3", "POST", "/api/ext/enrol", {"install": INST, "computer": "LAPTOP-09"}, {"X-WSA-Ext": TOKEN})
key = r.get("key", "")
check("a browser gets its own key, and hears blocking while away is on", st == 200 and r.get("away_block") is True, r)
H = {"X-WSA-Install": INST, "X-WSA-Key": key}

st, r, _ = run(OUT, "GET", "/api/ext/rules", None, {"X-WSA-Ext": TOKEN})
check("away, the shared key alone gets no rules", st == 403, st)
INST2 = "6f1c2d3e-0000-4000-8000-000000000003"
st, r, _ = run(OUT, "POST", "/api/ext/enrol", {"install": INST2}, {"X-WSA-Ext": TOKEN})
st, r, _ = run(OUT, "GET", "/api/ext/rules", None, {"X-WSA-Install": INST2, "X-WSA-Key": r.get("key", "")})
check("a laptop never seen in the office: the security categories only", st == 200 and r.get("group") is None
      and r.get("base") == ["malware", "phishing", "cryptojacking", "threats"], r)
st, r, _ = run("10.1.2.3", "GET", "/api/ext/rules", None, H)
check("in the office: its group by address", st == 200 and r.get("group") == "Laptops", r)
check("...remembered for when it is away", extension.installs()[INST].get("group") == "Laptops", extension.installs()[INST])
st, r, _ = run(OUT, "GET", "/api/ext/rules", None, H)
check("away: the rules of the group it was last seen in", st == 200 and r.get("group") == "Laptops" and r.get("block") is True
      and r["allow"] == ["casino.example/lessons", "news.example"] and r["deny"] == ["bad.example"]
      and r["base"] == ["malware", "adult", "gambling"] and r["safe_search"] is True and r["warn_minutes"] == 15, r)
check("...a category's own action (never Warn for a security one)", r.get("actions") == {"gambling": "warn"}, r.get("actions"))
check("...the schedule in minutes, Monday = 0", r.get("schedules") == [{"days": [0, 1, 2, 3, 4], "from": 540, "to": 1020,
      "block": ["games"], "allow": []}], r.get("schedules"))
check("...the block page's texts and Request access", r.get("texts", {}).get("block_title") and r.get("requests") is True
      and "cats" in r["texts"], r.get("texts"))
check("...every language by default, for the page to follow the browser", set(r.get("langs") or {}) >= {"en", "de", "fr"}
      and r["langs"]["de"]["away_blocked"].startswith("Von diesem Browser") and r.get("lang") == "en", r.get("langs"))
with open(tmp + "/language.json", "w") as f:
    json.dump({"people": "fr", "fallback": "en"}, f)
os.utime(tmp + "/language.json", (time.time() + 5, time.time() + 5))
st, r2, _ = run(OUT, "GET", "/api/ext/rules", None, H)
check("...one language for everyone: that one only", "langs" not in r2 and r2.get("lang") == "fr"
      and r2["texts"]["away_blocked"].startswith("Bloqué") and r2["v"] != r["v"], {k: r2.get(k) for k in ("lang", "v")})
os.unlink(tmp + "/language.json")
check("...and no filter yet", r.get("filter") is None, r.get("filter"))

# the away filter: built in the background when something in it changed
awayblock.refresh(wait=True)
m = awayblock.meta()
check("the away filter is built", m.get("version") and m.get("names") == 2003 and os.path.exists(awayblock.FILTER), m)
st, r, _ = run(OUT, "GET", "/api/ext/rules", None, H)
check("...the rules name its version", (r.get("filter") or {}).get("version") == m["version"], r.get("filter"))
st, body, resp = run(OUT, "GET", "/api/ext/filter", None, H)
with open(os.path.join(here, "away-filter.wxf"), "rb") as f:
    want = f.read()
check("...the browser fetches it", st == 200 and body == want and resp.headers.get("etag") == f'"{m["version"]}"', st)
st, _, _ = run(OUT, "GET", "/api/ext/filter", None, {**H, "If-None-Match": f'"{m["version"]}"'})
check("...and not again while it has not changed", st == 304, st)
t0 = os.path.getmtime(awayblock.META)
awayblock.refresh(wait=True)
check("not built again when nothing changed", os.path.getmtime(awayblock.META) == t0)
st, _, _ = run(OUT, "GET", "/api/ext/filter", None, {"X-WSA-Install": INST, "X-WSA-Key": "wrong"})
check("not without a right key", st == 401, st)

# the box's own answer for a site the filter matched
st, r, _ = run(OUT, "GET", "/api/ext/check?site=site6.example", None, H)
check("checked with the box: its group's answer", st == 200 and r.get("warn") is True and r.get("block") is False, r)
st, r, _ = run(OUT, "GET", "/api/ext/check?site=Other.Example.", None, H)
check("...a site the filter matched by chance: open", st == 200 and r == {"site": "other.example", "block": False,
      "warn": False, "category": None}, r)
st, r, _ = run(OUT, "GET", "/api/ext/check?site=" + "x" * 300, None, H)
check("...not a site name: refused", st == 422, st)
check("...asked by name, never with the laptop's public address", not any(OUT in a for a in asked), asked)

# Request access from away
st, r, _ = run(OUT, "POST", "/api/ext/request", {"site": "Site6.example", "who": "Pat", "why": "Supplier site",
                                                 "category": "gambling", "t": int(time.time()) - 60}, H)
check("Request access from away: taken", st == 200 and r.get("ok") is True, (st, r))
items = requests.collect()
mine = [x for x in items if x["site"] == "site6.example"]
check("...on the Requests page, under the laptop's office address and group, marked away",
      len(mine) == 1 and mine[0]["client"] == "10.1.2.3" and mine[0]["group"] == "Laptops" and mine[0].get("away") is True
      and mine[0]["who"] == "Pat (LAPTOP-09)" and mine[0]["why"] == "Supplier site", mine)
st, _, _ = run(OUT, "POST", "/api/ext/request", {"site": "not a site", "why": "x"}, H)
check("...a bad site name is refused", st == 422, st)

# only security threats while away (Settings, Browser extension)
conf.update(away_scope="security")
extension._save(conf)
st, r, _ = run(OUT, "GET", "/api/ext/rules", None, H)
check("security threats only: the security categories, the group's Always allow list kept", st == 200
      and r.get("scope") == "security" and r["base"] == ["malware", "phishing", "cryptojacking", "threats"]
      and r["allow"] == ["casino.example/lessons", "news.example"] and r["deny"] == [] and r["actions"] == {}
      and r["schedules"] == [] and r["safe_search"] is False, r)
st, r, _ = run(OUT, "GET", "/api/ext/check?site=site6.example", None, H)
check("...the box's check: a site its group warns about is open away", st == 200 and r["block"] is False and r["warn"] is False, r)
conf.update(away_scope="group")
extension._save(conf)

# turned off by the administrator
conf.update(away_block=False)
extension._save(conf)
st, r, _ = run(OUT, "GET", "/api/ext/rules", None, H)
check("blocking while away off: the extension is told", st == 200 and r == {"block": False, "v": "off"}, r)
st, _, _ = run(OUT, "GET", "/api/ext/here", None, H)
check("'here' is not answered on the away listener (that is how a laptop knows it is away)", st == 404, st)
sys.exit(1 if fails else 0)
