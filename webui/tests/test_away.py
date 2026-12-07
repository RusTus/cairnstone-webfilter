#!/usr/bin/env python3
"""The away listener (away.py): only the extension is answered; away, only a browser's own key; reports kept under
the laptop's office address, marked away, within the hours the administrator allows. In-process, no server.
Usage: test_away.py"""
import asyncio
import json
import os
import sys
import tempfile
import time

tmp = tempfile.mkdtemp()
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1")
os.makedirs(tmp + "/state"), os.makedirs(tmp + "/logs")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import httpx  # noqa: E402

from wsaweb import away, extension  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


OUT = "192.0.2.77"  # stands for a public address (a home connection): documentation ranges are not "global"
extension.is_away = lambda ip: ip == OUT
TOKEN = "shared-token-from-group-policy"
conf = {"enabled": True, "token": TOKEN, "box": "https://filter.example.com:8443", "away": "https://filter.example.com:8444",
        "away_report": "always"}
extension._save(conf)


async def req(ip, method, path, body=None, headers=None):
    tr = httpx.ASGITransport(app=away.app, client=(ip, 40000))
    async with httpx.AsyncClient(transport=tr, base_url="https://filter.example.com:8444") as c:
        r = await c.request(method, path, json=body, headers=headers or {})
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, r.text


def run(*a, **k):
    return asyncio.run(req(*a, **k))


now = int(time.time())
INST = "6f1c2d3e-0000-4000-8000-000000000001"
nav = lambda t, u: {"k": "nav", "t": t, "url": u, "how": "typed", "title": "x"}  # noqa: E731

for path in ("/", "/api/auth/me", "/api/ext", "/api/ext/policy.reg", "/static/app.js", "/api/activity/events"):
    st, _ = run(OUT, "GET", path)
    check(f"not answered here: {path}", st in (404, 405), st)
st, _ = run(OUT, "POST", "/api/auth/login", {"username": "admin", "password": "admin"})
check("no sign-in here", st == 404, st)

st, r = run(OUT, "POST", "/api/ext/events", {"events": [nav(now, "https://a.example/")]}, {"X-WSA-Ext": TOKEN})
check("away, the shared key alone is not taken", st == 403, (st, r))
st, r = run(OUT, "POST", "/api/ext/enrol", {"install": INST, "computer": "LAPTOP-07"}, {"X-WSA-Ext": "wrong"})
check("a key is not given for a wrong shared key", st == 403, st)
st, r = run("10.1.2.3", "POST", "/api/ext/enrol", {"install": INST, "computer": "LAPTOP-07", "user": "pat"}, {"X-WSA-Ext": TOKEN})
key = r.get("key", "") if isinstance(r, dict) else ""
check("a browser gets its own key (from inside: its office address is kept)", st == 200 and len(key) > 20
      and extension.installs()[INST]["ip"] == "10.1.2.3" and r.get("away_report") == "always", (st, r))
check("...the key itself is not stored", key not in open(extension.INSTALLS).read())
H = {"X-WSA-Install": INST, "X-WSA-Key": key}
st, r = run(OUT, "POST", "/api/ext/events", {"install": INST, "browser": "Edge", "events": [nav(now - 60, "https://away.example/")]}, H)
check("away, with its own key: taken", st == 200 and r.get("kept") == 1, (st, r))
with open(extension.PAGES) as f:
    rows = [json.loads(x) for x in f]
check("...marked away, under its office address; its public address is not stored",
      rows[-1].get("away") is True and rows[-1]["ip"] == "10.1.2.3" and OUT not in json.dumps(rows), rows[-1])
check("...and when it was last seen away", extension.installs()[INST].get("away_last", 0) >= now - 5)
pg = extension.pages(24, "10.1.2.3")
check("the device's pages say Away", pg["pages"] and pg["pages"][0]["away"] is True, pg["pages"][:1])
st, r = run(OUT, "POST", "/api/ext/events", {"events": []}, {"X-WSA-Install": INST, "X-WSA-Key": "not-it"})
check("a wrong key: asked to get a new one", st == 401, st)
st, r = run(OUT, "GET", "/api/ext/config", None, H)
check("its settings", st == 200 and r.get("away_report") == "always", (st, r))

# working hours: a report outside them is not kept
lt = time.localtime(now)
conf.update(away_report="work", work_days=[lt.tm_wday], work_from="00:00", work_to="23:59")
extension._save(conf)
other = now - 86400 * 2 if (lt.tm_wday - 2) % 7 not in conf["work_days"] else now - 86400 * 3
st, r = run(OUT, "POST", "/api/ext/events", {"events": [nav(now - 30, "https://in.example/"), nav(other, "https://out.example/")]}, H)
check("only working hours: the report from another day is not kept", st == 200 and r.get("kept") == 1, (st, r))
conf.update(away_report="off")
extension._save(conf)
st, r = run(OUT, "POST", "/api/ext/events", {"events": [nav(now - 20, "https://never.example/")]}, H)
check("never while away: nothing kept (the browser may drop them)", st == 200 and r.get("kept") == 0, (st, r))
st, r = run("10.1.2.3", "POST", "/api/ext/events", {"events": [nav(now - 10, "https://office.example/")]}, H)
check("...in the office it reports as usual", st == 200 and r.get("kept") == 1, (st, r))

# one laptop turned off
extension._change_installs(lambda d: d[INST].update(off=True))
st, _ = run(OUT, "POST", "/api/ext/events", {"events": [nav(now, "https://x.example/")]}, H)
check("a turned-off laptop's reports are refused", st == 403, st)
st, _ = run(OUT, "POST", "/api/ext/enrol", {"install": INST}, {"X-WSA-Ext": TOKEN})
check("...and it cannot get a new key", st == 403, st)

# too many
st = 0
for _ in range(away.PER_MINUTE + 1):
    st, _ = run("192.0.2.99", "GET", "/api/ext/config")
check("too many requests from one address are turned away", st == 429, st)
st, xml = run(OUT, "GET", "/ext/update.xml")
check("updates offered from the away address", st == 200 and "https://filter.example.com:8444/ext/filter.crx" in xml, xml[:300])
sys.exit(1 if fails else 0)
