"""Screenshots by what is on screen (onscreen.py): the box asks the agent, in the answer to its report, for one when a
Not work program or site is in front for the first time that day, when one stays in front for the set minutes, or when
a window title holds a watched word; each per group, off unless turned on, only where screenshots are on; a browser's
page from the extension (by the window title, else the last page). In-process, no server. Usage: test_onscreen.py"""
import asyncio
import os
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
for d in ("state", "logs", "agent", "shots"):
    os.makedirs(os.path.join(tmp, d))
with open(tmp + "/filter.toml", "w") as f:
    f.write('[[group]]\nname = "Office"\nsubnets = ["192.0.2.0/24"]\n')
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1", WSA_AGENT_DIR=tmp + "/agent",
                  WSA_FILTER=tmp + "/filter.toml", WSA_HISTORY_DB=tmp + "/state/history.db", WSA_SHOT_DIR=tmp + "/shots",
                  WSA_SEARCHES_CONF=tmp + "/searches.json")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from wsaweb import agent, auth, awayblock, onscreen, review, shots, worktime  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


review._groups_of_clients = lambda: {}
awayblock._group_by_address = lambda ip: None
app = FastAPI()
app.include_router(agent.router)
app.include_router(worktime.router)
app.include_router(shots.router)
app.dependency_overrides[auth.current_user] = lambda: "admin1"
app.dependency_overrides[auth.admin_user] = lambda: "admin1"
audits = []
shots.audit = lambda *a, **k: audits.append((a, k))


async def main():
    tr = httpx.ASGITransport(app=app, client=("192.0.2.42", 50000))
    async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
        await c.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com", "titles": True})
        tok = (await c.get("/api/agent")).json()["token"]
        e = (await c.post("/api/agent/enrol", json={"computer": "PC-0042", "version": "1.0.0"}, headers={"X-WSA-Agent-Token": tok})).json()
        h = {"X-WSA-Agent": e["id"], "X-WSA-Key": e["key"]}
        st = await c.put("/api/worktime/Office", json={"marks": {}, "work_sites": [], "not_sites": ["videos.example"],
                                                  "work_apps": ["excel.exe"], "not_apps": ["game.exe"]})
        check("work and not work set", st.status_code == 200, st.text)
        user = "EXAMPLE\\pat"

        async def report(segs):
            r = await c.post("/api/agent/events", json={"computer": "PC-0042", "version": "1.1.0",
                                                         "sessions": [{"user": user, "records": [], "segments": segs}]}, headers=h)
            return r.json()

        now = int(time.time())
        game = [{"s": now - 60, "e": now, "app": "game.exe", "title": "Cards", "st": "a"}]
        got = await report(game)
        check("screenshots off: nothing asked", "shoot" not in got, got)

        base = {"on": True, "every": 10, "keep": 14, "notice": True}
        st = await c.put("/api/shots/settings", json={"groups": {"Office": {**base, "stay": 45}}})
        check("not work in front: 10, 20 or 30 minutes", st.status_code == 422, st.text)
        st = await c.put("/api/shots/settings", json={"groups": {"Office": base}})
        got = await report(game)
        check("screenshots on, these off: nothing asked", "shoot" not in got, got)

        st = await c.put("/api/shots/settings", json={"groups": {"Office": {**base, "first_not": True, "stay": 10, "words": True}}})
        check("turned on", st.status_code == 200, st.text)
        check("...in the Admin log", "first+stay10+words" in audits[-1][1]["onscreen"], audits[-1])
        g = (await c.get("/api/shots/settings")).json()
        check("the notice says so", "not used for work" in g["notice_text"] and g["groups"]["Office"]["stay"] == 10, g["notice_text"])
        check("the agent is told the same words", "not used for work" in shots.for_pc("192.0.2.42")["notice"])

        got = await report([{"s": now - 60, "e": now, "app": "excel.exe", "title": "Budget.xlsx", "st": "a"}])
        check("work in front: nothing asked", "shoot" not in got, got)
        got = await report(game)
        check("the first not work of the day: asked", got.get("shoot") == [{"user": user, "app": "game.exe", "why": "first-not"}], got)
        onscreen._STATE[worktime.norm_user(user)]["asked"] = 0   # (no wait between asks in the test)
        got = await report(game)
        check("only once that day", "shoot" not in got, got)
        # it stays in front: after 10 minutes, asked again, and again each 10 minutes
        s = onscreen._STATE[worktime.norm_user(user)]
        s["run"], s["asked"] = now - 601, 0
        got = await report(game)
        check("a long stay: asked", got.get("shoot") == [{"user": user, "app": "game.exe", "why": "long-stay"}], got)
        s["asked"] = 0
        got = await report(game)
        check("not again at once", "shoot" not in got, got)
        s["asked"] = 0
        old = [{"s": now - 60, "e": now - 30, "app": "game.exe", "title": "Cards", "st": "a"},
               {"s": now - 30, "e": now, "app": "game.exe", "title": "Cards", "st": "i"}]
        got = await report(old)
        check("idle now: nothing asked", "shoot" not in got and "run" not in s, got)

        # a browser: the page by the window title (the extension reported it)
        onscreen.note_page(user, "192.0.2.42", now - 400, 300, "www.videos.example", "Funny cats - Videos")
        onscreen.note_page(user, "192.0.2.42", now - 100, 60, "intranet.example", "Orders")
        s.clear()
        got = await report([{"s": now - 60, "e": now, "app": "msedge.exe", "title": "Funny cats - Videos - Microsoft Edge", "st": "a", "browser": True}])
        check("a not work site in the browser: asked", got.get("shoot") == [{"user": user, "app": "msedge.exe", "why": "first-not"}], got)
        s["asked"] = 0
        check("another page: the extension's last one", onscreen.page_of(user, "192.0.2.42", "Something - Microsoft Edge", now) == "intranet.example")

        # a watched word in a window title (the Search terms list)
        s["asked"] = 0
        got = await report([{"s": now - 60, "e": now, "app": "msedge.exe", "title": "where to buy a gun - Search - Microsoft Edge", "st": "a", "browser": True}])
        check("a watched word in the title: asked", got.get("shoot") == [{"user": user, "app": "msedge.exe", "why": "word"}], got)
        s["asked"] = 0
        got = await report([{"s": now - 60, "e": now, "app": "msedge.exe", "title": "where to buy a gun - Search - Microsoft Edge", "st": "a", "browser": True}])
        check("the same title: not again soon", "shoot" not in got, got)

        # one ask per person in 2 minutes
        s.clear()
        got1 = await report(game)
        got2 = await report(game)
        check("one ask at a time", "shoot" in got1 and "shoot" not in got2, (got1, got2))

        # the agent's shot says why; kept with it
        st = await c.put("/api/shots/settings", json={"groups": {"Office": {**base, "words": True}}})
        g = (await c.get("/api/shots/settings")).json()
        check("words alone: the notice says so too", "watched word" in g["notice_text"], g["notice_text"])
        st = await c.put("/api/shots/settings", json={"groups": {"Office": {**base, "words": True}}, "notice_text": g["notice_text"]})
        check("the box's own words are not saved as custom", "notice_text" not in shots._load() or not shots._load()["notice_text"], shots._load())


asyncio.run(main())
sys.exit(1 if fails else 0)
