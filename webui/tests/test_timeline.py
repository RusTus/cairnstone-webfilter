"""The day to the second (agent.py timeline.jsonl, person.timeline): segments are kept from the agent's reports (titles
only when kept, bad ones dropped), joined across the minute cuts, counted by the group's settings (a browser stretch by
the extension's page), idle and locked apart; an older agent's minute records draw the day instead; each look needs a
reason. In-process, no server. Usage: test_timeline.py"""
import asyncio
import json
import os
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
for d in ("state", "logs", "agent"):
    os.makedirs(os.path.join(tmp, d))
with open(tmp + "/filter.toml", "w") as f:
    f.write('[[group]]\nname = "Office"\nsubnets = ["192.0.2.0/24"]\n')
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1", WSA_AGENT_DIR=tmp + "/agent",
                  WSA_FILTER=tmp + "/filter.toml", WSA_HISTORY_DB=tmp + "/state/history.db")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from wsaweb import agent, auth, awayblock, person, review, worktime  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


review._groups_of_clients = lambda: {}
awayblock._group_by_address = lambda ip: None
app = FastAPI()
app.include_router(agent.router)
app.include_router(person.router)
app.include_router(worktime.router)
app.dependency_overrides[auth.current_user] = lambda: "admin1"
app.dependency_overrides[auth.admin_user] = lambda: "admin1"
audits = []
person.audit = lambda *a, **k: audits.append((a, k))

now = int(time.time())
tz = time.localtime(now).tm_gmtoff
day = ((now + tz) // 86400) * 86400 - tz
t0 = max(day + 60, now - 3 * 3600)   # earlier today (or just after midnight)
t0 -= t0 % 60


async def main():
    tr = httpx.ASGITransport(app=app, client=("192.0.2.42", 50000))
    async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
        await c.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com", "titles": True})
        tok = (await c.get("/api/agent")).json()["token"]
        e = (await c.post("/api/agent/enrol", json={"computer": "PC-0042", "version": "1.0.0"}, headers={"X-WSA-Agent-Token": tok})).json()
        h = {"X-WSA-Agent": e["id"], "X-WSA-Key": e["key"]}
        segs = [
            {"s": t0, "e": t0 + 40, "app": "excel.exe", "title": "Budget.xlsx", "st": "a"},
            {"s": t0 + 40, "e": t0 + 60, "app": "msedge.exe", "title": "Video", "st": "a", "browser": True},
            {"s": t0 + 60, "e": t0 + 100, "app": "msedge.exe", "title": "Video", "st": "a", "browser": True},   # the minute cut
            {"s": t0 + 100, "e": t0 + 200, "app": "msedge.exe", "title": "Video", "st": "i", "browser": True},
            {"s": t0 + 200, "e": t0 + 260, "st": "l"},
            {"s": t0 + 300, "e": t0 + 290, "app": "x.exe", "st": "a"},             # ends before it starts
            {"s": t0, "e": t0 + 10, "app": "bad\\path.exe", "st": "a"},             # a path, not a name
            {"s": t0, "e": t0 + 10, "app": "x.exe", "st": "z"},                     # no such state
            {"s": now + 3600, "e": now + 3700, "app": "x.exe", "st": "a"},          # the future
        ]
        rep = {"computer": "PC-0042", "version": "1.1.0", "sessions": [{"user": "EXAMPLE\\pat", "records": [], "segments": segs}]}
        st = await c.post("/api/agent/events", json=rep, headers=h)
        check("a report with a timeline is taken", st.status_code == 200, st.text)
        kept = [json.loads(ln) for ln in open(agent.TIMELINE)]
        check("the good segments are kept, the bad ones dropped", len(kept) == 5, kept)
        check("each with the PC and the person", all(k["user"] == "EXAMPLE\\pat" and k["computer"] == "PC-0042" for k in kept), kept)
        check("a locked stretch has no program", "app" not in kept[4] and kept[4]["st"] == "l", kept[4])
        await c.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com", "titles": False})
        await c.post("/api/agent/events", json={**rep, "sessions": [{"user": "EXAMPLE\\sam", "records": [], "segments": segs[:1]}]}, headers=h)
        last = [json.loads(ln) for ln in open(agent.TIMELINE)][-1]
        check("titles off: none kept", last["user"] == "EXAMPLE\\sam" and "title" not in last, last)

        # the extension saw a video site in front during the browser stretch
        events = [{"k": "active", "t": t0 + 40, "secs": 60, "url": "https://www.videos.example/watch", "user": "EXAMPLE\\pat"}]
        st = await c.put("/api/worktime/Office", json={"marks": {}, "work_sites": [], "not_sites": ["videos.example"],
                                                  "work_apps": ["excel.exe"], "not_apps": []})
        check("not-work sites set", st.status_code == 200, st.text)
        tl = person.timeline("EXAMPLE\\pat", now, events=events)
        sg = tl["segments"]
        check("from the timeline, to the second", tl["source"] == "seconds" and tl["day"] == day, tl)
        check("joined across the minute cut", len(sg) == 4 and sg[1]["s"] == t0 + 40 and sg[1]["e"] == t0 + 100, sg)
        check("a program counts by the group's settings", sg[0]["mark"] == "work" and sg[0]["title"] == "Budget.xlsx", sg[0])
        check("a browser stretch counts by the page in front", sg[1].get("site") == "www.videos.example" and sg[1]["mark"] == "not", sg[1])
        check("idle and locked apart", sg[2]["mark"] == "idle" and sg[3]["mark"] == "locked", sg[2:])
        check("the totals", tl["secs"] == {"work": 40, "neutral": 0, "not": 60, "idle": 100, "locked": 60, "kept": 0}, tl["secs"])
        other = person.timeline("EXAMPLE\\pat", now - 86400 * 3, events=events, records=[])
        check("another day: nothing", other["segments"] == [] and other["source"] == "", other)

        # an older agent: the minute records draw the day
        recs = [{"t": t0, "user": "EXAMPLE\\robin", "ip": "192.0.2.50", "app": "excel.exe", "active": 30, "idle": 0, "locked": 0},
                {"t": t0, "user": "EXAMPLE\\robin", "ip": "192.0.2.50", "app": "mystery.exe", "active": 20, "idle": 10, "locked": 0},
                {"t": t0 + 60, "user": "EXAMPLE\\robin", "ip": "192.0.2.50", "app": "", "active": 0, "idle": 0, "locked": 60}]
        tl = person.timeline("EXAMPLE\\robin", now, segments=[], records=recs, events=[])
        sg = tl["segments"]
        check("an older agent: drawn from the minutes", tl["source"] == "minutes" and [(x["s"] - t0, x["e"] - t0, x["mark"]) for x in sg] ==
              [(0, 30, "work"), (30, 50, "neutral"), (50, 60, "idle"), (60, 120, "locked")], sg)

        # a jiggler: the agent sends an idle stretch kept looking used, reaching back over minutes it sent as at the keyboard
        await c.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com", "titles": True})
        jig = [{"s": t0, "e": t0 + 60, "app": "excel.exe", "st": "a", "keys": 40, "clicks": 3, "moves": 20},
               {"s": t0 + 60, "e": t0 + 120, "app": "excel.exe", "st": "a", "moves": 3},
               {"s": t0 + 120, "e": t0 + 180, "app": "excel.exe", "st": "a", "moves": 3},
               {"s": t0 + 70, "e": t0 + 240, "app": "excel.exe", "st": "i", "kept": True, "moves": 9, "keys": "lots"}]
        await c.post("/api/agent/events", json={**rep, "sessions": [{"user": "EXAMPLE\\lee", "records": [], "segments": jig}]}, headers=h)
        got = [json.loads(ln) for ln in open(agent.TIMELINE)][-4:]
        check("counts and the kept flag are stored (bad counts dropped)", got[0]["keys"] == 40 and got[3].get("kept") and "keys" not in got[3], got)
        tl = person.timeline("EXAMPLE\\lee", now, events=[])
        sg = tl["segments"]
        check("the kept stretch wins over what was sent before it", [(x["s"] - t0, x["e"] - t0, x["mark"], bool(x.get("kept"))) for x in sg] ==
              [(0, 70, "work", False), (70, 240, "idle", True)], sg)
        check("kept in the totals, and the input counted", tl["secs"]["kept"] == 170 and tl["secs"]["work"] == 70 and
              tl["input"] == {"keys": 40, "clicks": 3, "scrolls": 0, "moves": 32}, tl)

        st = await c.get("/api/person/timeline", params={"person": "EXAMPLE\\pat", "day": now, "reason": "short"})
        check("a look needs a reason", st.status_code == 422)
        st = await c.get("/api/person/timeline", params={"person": "EXAMPLE\\pat", "day": now, "reason": "their manager asked, ticket 12"})
        check("with a reason: the day", st.status_code == 200 and st.json()["segments"], st.text)
        check("...written to the Admin log", audits and audits[-1][0][1] == "person-timeline" and audits[-1][1]["day"] == day, audits)


asyncio.run(main())
sys.exit(1 if fails else 0)
