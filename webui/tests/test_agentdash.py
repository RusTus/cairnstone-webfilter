#!/usr/bin/env python3
"""Agents page (agentdash.py): every PC with the agent, work share per PC (most and least productive), programs used
most, not-work programs and sites, busy hours, agent health. In-process, no server. Usage: test_agentdash.py"""
import json
import os
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
for d in ("state", "logs"):
    os.makedirs(os.path.join(tmp, d))
with open(tmp + "/filter.toml", "w") as f:
    f.write('[[group]]\nname = "Everyone"\nsubnets = ["0.0.0.0/0"]\n\n'
            '[[group]]\nname = "Office"\nsubnets = ["192.0.2.0/24"]\n')
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1", WSA_FILTER=tmp + "/filter.toml",
                  WSA_HISTORY_DB=tmp + "/state/history.db")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from wsaweb import agentdash, auth, review  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


# a fixed day, at noon local time: nothing here depends on when the test runs
tz = time.localtime().tm_gmtoff
noon = (int(time.time()) + tz) // 86400 * 86400 - tz - 86400 + 12 * 3600
since, until = noon - 4 * 3600, noon + 4 * 3600


def rec(pc, ip, t, app, active, user="EXAMPLE\\pat", **kw):
    return {"t": t, "pc": pc, "ip": ip, "computer": pc.upper(), "user": user, "app": app, "active": active,
            "idle": kw.pop("idle", 0), "locked": kw.pop("locked", 0), **kw}


records = [
    # PC a (Office group): an hour of Excel, ten minutes of a game, twenty in Edge (15 on a game site)
    rec("pc-a", "192.0.2.42", noon - 3 * 3600, "excel.exe", 1800),
    rec("pc-a", "192.0.2.42", noon, "excel.exe", 1800, idle=600),
    rec("pc-a", "192.0.2.42", noon + 600, "steam.exe", 600),
    rec("pc-a", "192.0.2.42", noon + 1200, "msedge.exe", 1200, browser=True, locked=300),
    # PC b (Everyone): an hour of Excel only
    rec("pc-b", "192.0.2.43", noon - 3600, "excel.exe", 3600, user="EXAMPLE\\sam"),
    # PC c: ten minutes, too little to rank
    rec("pc-c", "192.0.2.44", noon, "excel.exe", 600, user="EXAMPLE\\lee"),
    # outside the period, and a record of a PC never enrolled with no pc id
    rec("pc-a", "192.0.2.42", since - 3600, "steam.exe", 9999),
    {"t": noon, "ip": "192.0.2.50", "app": "excel.exe", "active": 60},
]
segments = [
    {"s": noon + 100, "e": noon + 400, "pc": "pc-a", "st": "i", "kept": True},
    {"s": noon, "e": noon + 60, "pc": "pc-a", "st": "a", "keys": 50, "clicks": 10},
]
events = [
    {"k": "active", "t": noon + 1300, "ip": "192.0.2.42", "url": "https://games.example/x", "secs": 900},
    {"k": "active", "t": noon + 1300, "ip": "192.0.2.99", "url": "https://games.example/x", "secs": 999},  # no agent there
]
pcs = [
    {"id": "pc-a", "computer": "PC-A", "ip": "192.0.2.42", "os": "windows", "last": until - 60, "off": False, "silent": False,
     "behind": False, "screen_off": []},
    {"id": "pc-b", "computer": "PC-B", "ip": "192.0.2.43", "os": "windows", "last": until - 60, "off": False, "silent": False,
     "behind": True, "screen_off": []},
    {"id": "pc-c", "computer": "PC-C", "ip": "192.0.2.44", "os": "mac", "last": until - 60, "off": False, "silent": False,
     "behind": False, "screen_off": ["lee"]},
    {"id": "pc-d", "computer": "PC-D", "ip": "192.0.2.45", "os": "windows", "last": until - 9 * 86400, "off": False,
     "silent": True, "behind": False, "screen_off": []},
]
r = agentdash.build(since, until, records, segments, events, pcs, lambda sites: {"games.example": "games"},
                    {"192.0.2.42": "Office"}, ["Everyone", "Office"])
by = {p["id"]: p for p in r["pcs"]}
a, b, c = by["pc-a"], by["pc-b"], by["pc-c"]
check("each PC with records in the period, not the one with no id", set(by) == {"pc-a", "pc-b", "pc-c"}, list(by))
check("a PC's group from its address", a["group"] == "Office" and b["group"] == "Everyone", (a["group"], b["group"]))
check("work: programs; not work: a game and a game site; neutral: browser time with no page",
      a["secs"] == {"work": 3600, "neutral": 300, "not": 1500}, a["secs"])
check("the share of work", a["pct"] == round(100 * 3600 / 5400) and b["pct"] == 100, (a["pct"], b["pct"]))
check("most productive first", [p["id"] for p in r["pcs"]] == ["pc-b", "pc-a", "pc-c"] and b["rank"] == 1 and a["rank"] == 2,
      [p["id"] for p in r["pcs"]])
check("too little time: not ranked", not c["ranked"] and "rank" not in c, c)
check("idle and locked kept apart", a["idle"] == 600 and a["locked"] == 300 and a["active"] == 5400, a)
check("main user and the PC's name", a["user"] == "EXAMPLE\\pat" and a["computer"] == "PC-A", a)
check("its top programs", a["top"][0]["app"] == "excel.exe" and a["top"][0]["secs"] == 3600, a["top"])
check("usual first and last activity (from local midnight)", a["start"] == 9 * 3600 and a["end"] == 12 * 3600 + 1260,
      (a["start"], a["end"]))
check("kept looking used (a jiggler)", a["kept"] == 300, a["kept"])
check("keys and clicks per hour at the keyboard (counts only)", a["inputs_per_hour"] == round(60 * 3600 / 5400), a["inputs_per_hour"])
check("programs used most, on how many PCs", r["apps"][0]["app"] == "excel.exe" and r["apps"][0]["secs"] == 7800
      and r["apps"][0]["pcs"] == 3 and r["apps"][0]["mark"] == "work", r["apps"][:1])
check("a browser is marked as one", any(x["app"] == "msedge.exe" and x["mark"] == "browser" for x in r["apps"]), r["apps"])
check("not-work programs", r["not_apps"] == [{"app": "steam.exe", "secs": 600, "pcs": 1, "category": "games"}], r["not_apps"])
check("not-work sites, only from PCs with the agent", r["not_sites"] == [{"site": "games.example", "secs": 900, "pcs": 1, "category": "games"}],
      r["not_sites"])
check("all PCs' share of work", r["totals"]["pct"] == round(100 * 7800 / 9600), r["totals"])
check("busy hours: the time at the keyboard by hour of day", sum(r["hours"]) == 9600 and r["hours"][12] > 0, r["hours"])
check("by day", len(r["days"]) == 1 and r["days"][0]["work"] == 7800, r["days"])
h = r["health"]
check("agent health: silent, behind, Mac without Screen Recording", h["pcs"] == 4 and h["reporting"] == 3 and h["silent"] == ["PC-D"]
      and h["behind"] == ["PC-B"] and h["screen_off"] == ["PC-C"] and h["in_period"] == 3, h)

# the API: a reason, and the Admin log
review._groups_of_clients = lambda: {}
app = FastAPI()
app.include_router(agentdash.router)
app.dependency_overrides[auth.current_user] = lambda: "boss"
now = int(time.time())
with open(tmp + "/logs/apps.jsonl", "w") as f:
    f.write(json.dumps(rec("pc-a", "192.0.2.42", now - 120, "excel.exe", 60)) + "\n")


async def main():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as cl:
        st = await cl.get("/api/agentdash", params={"days": 7, "reason": "short"})
        check("a reason is needed", st.status_code == 422, st.text)
        st = await cl.get("/api/agentdash", params={"days": 7, "reason": "monthly review, ticket 9"})
        j = st.json()
        check("the dashboard", st.status_code == 200 and j["pcs"][0]["active"] == 60 and j["viewed_by"] == "boss", st.text[:300])
        st = await cl.get("/api/agentdash", params={"days": 99, "reason": "monthly review, ticket 9"})
        check("a period too long is refused", st.status_code == 422)
    log = open(os.path.join(tmp, "logs", "admin.jsonl")).read()
    check("in the Admin log with the reason", '"agent-dashboard"' in log and "ticket 9" in log, log[-300:])


import asyncio  # noqa: E402

asyncio.run(main())
print("all agent dashboard checks passed" if not fails else f"{fails} agent dashboard checks FAILED")
sys.exit(1 if fails else 0)
