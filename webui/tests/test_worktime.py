#!/usr/bin/env python3
"""Work time (worktime.py): browser time in front counted as work / neutral / not work by a policy group's settings,
in Usage for a person. In-process, no server. Usage: test_worktime.py"""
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

from wsaweb import appcat, auth, devices, history, person, review, worktime  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


class FakeIdent:
    def admin_name(self, ip):
        return None

    def auto_name(self, ip):
        return None


devices.Ident = FakeIdent
review._groups_of_clients = lambda: {"192.0.2.42": "Office"}
app = FastAPI()
app.include_router(person.router)
app.include_router(worktime.router)
app.include_router(appcat.router)
who = {"user": "boss"}
app.dependency_overrides[auth.current_user] = lambda: who["user"]
app.dependency_overrides[auth.admin_user] = lambda: who["user"]

now = int(time.time())
# Time is counted per local day: keep every made-up event on one day (just before midnight in the first hours)
_tz = time.localtime(now).tm_gmtoff
_since_midnight = (now + _tz) % 86400
if _since_midnight < 3 * 3600:
    now -= _since_midnight + 60
h = now - now % 3600
db = history.connect()
db.executemany("INSERT INTO hourly (hour, client, site, user, category, lookups) VALUES (?,?,?,?,?,?)", [
    (h - 3600, "192.0.2.42", "games.example", "EXAMPLE\\pat", "games", 5),
    (h - 3600, "192.0.2.42", "news.example", "EXAMPLE\\pat", "", 5),
    (h - 3600, "192.0.2.42", "sharepoint.com", "EXAMPLE\\pat", "", 5),
])
db.commit()
db.close()
ev = [
    {"k": "active", "t": now - 600, "ip": "192.0.2.42", "user": "pat", "url": "https://contoso.sharepoint.com/x", "secs": 600},
    {"k": "active", "t": now - 500, "ip": "192.0.2.42", "user": "PAT@example.com", "url": "https://www.games.example/", "secs": 120},
    {"k": "active", "t": now - 400, "ip": "192.0.2.42", "url": "https://news.example/a", "secs": 60},   # no name: by device
    {"k": "active", "t": now - 300, "ip": "192.0.2.99", "user": "sam", "url": "https://games.example/", "secs": 999},
    {"k": "active", "t": now - 300, "ip": "192.0.2.99", "url": "https://games.example/", "secs": 999},  # someone else's PC
    {"k": "nav", "t": now - 300, "ip": "192.0.2.42", "user": "pat", "url": "https://games.example/"},
    {"k": "active", "t": now - 40 * 86400, "ip": "192.0.2.42", "user": "pat", "url": "https://games.example/", "secs": 5},
]
with open(tmp + "/logs/pages.jsonl", "w") as f:
    f.write("\n".join(json.dumps(e) for e in ev) + "\n")


async def main():
    tr = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
        q = {"person": "EXAMPLE\\pat", "days": 7, "reason": "manager asked, ticket 12"}
        r = (await c.get("/api/person/usage", params=q)).json()
        w = r.get("work") or {}
        check("the group is the one the person's device was filtered with", w.get("group") == "Office", w.get("group"))
        check("work: a starter work site (and the names under it)", w.get("secs", {}).get("work") == 600, w.get("secs"))
        check("not work: a game, by its category, under another spelling of the name", w["secs"]["not"] == 120, w["secs"])
        check("neutral: no category; an event with no name counts by the person's device", w["secs"]["neutral"] == 60, w["secs"])
        check("someone else's time is left out, and old time", w["total"] == 780, w["total"])
        check("the percentage", w["pct"] == round(100 * 600 / 780), w["pct"])
        check("by day", sum(d["work"] + d["neutral"] + d["not"] for d in w["days"]) == 780, w["days"])
        by = {s["site"]: s for s in w["sites"]}
        check("sites say why", by["sharepoint.com"]["why"] == "work list" and by["games.example"]["why"] == "category", by)

        who["user"] = "admin1"
        st = await c.post("/api/worktime/Office/site", json={"site": "www.News.example", "mark": "work"})
        check("count a site as work", st.status_code == 200 and "news.example" in st.json()["work_sites"], st.text)
        st = await c.post("/api/worktime/Office/site", json={"site": "games.example", "mark": "work"})
        r = (await c.get("/api/person/usage", params=q)).json()["work"]
        check("a site on the list wins over its category", r["secs"] == {"work": 780, "neutral": 0, "not": 0}, r["secs"])
        st = await c.post("/api/worktime/Office/site", json={"site": "games.example", "mark": "none"})
        check("take a site off the lists", "games.example" not in st.json()["work_sites"])
        st = await c.post("/api/worktime/Office/site", json={"site": "contoso.sharepoint.com", "mark": "not"})
        r = (await c.get("/api/person/usage", params=q)).json()["work"]
        check("the longest match wins (a Not-work name under a work site)", r["secs"] == {"work": 60, "neutral": 0, "not": 720}, r["secs"])

        r = (await c.get("/api/person/usage", params={**q, "group": "Everyone"})).json()["work"]
        check("another group's settings, when picked", r["group"] == "Everyone" and r["secs"]["work"] == 600, r)

        st = await c.put("/api/worktime/Everyone", json={"marks": {"games": "neutral", "": "work"}, "work_sites": [], "not_sites": ["sharepoint.com"]})
        check("save a group's settings", st.status_code == 200 and st.json()["marks"]["games"] == "neutral", st.text)
        r = (await c.get("/api/person/usage", params={**q, "group": "Everyone"})).json()["work"]
        check("...and they count", r["secs"] == {"work": 60, "neutral": 120, "not": 600}, r["secs"])
        g = (await c.get("/api/worktime")).json()
        check("the settings list each group, starter work sites filled in", g["groups"]["Office"]["work_sites"][0] == "office.com"
              and g["groups"]["Everyone"]["work_sites"] == [], g["groups"])
        check("an unknown group is a 404", (await c.put("/api/worktime/Nope", json={})).status_code == 404)
        check("a bad mark is refused", (await c.put("/api/worktime/Office", json={"marks": {"games": "maybe"}})).status_code == 422)
        check("a bad site is refused", (await c.post("/api/worktime/Office/site", json={"site": "not a site", "mark": "work"})).status_code == 422)

        # ---- with the Windows agent: program time ----
        ag = [
            {"t": now - 700, "ip": "192.0.2.42", "user": "EXAMPLE\\pat", "app": "excel.exe", "active": 1200, "idle": 100, "locked": 0},
            {"t": now - 650, "ip": "192.0.2.42", "user": "EXAMPLE\\pat", "app": "steam.exe", "active": 300, "idle": 0, "locked": 0},
            {"t": now - 640, "ip": "192.0.2.42", "user": "EXAMPLE\\pat", "app": "erp9.exe", "active": 400, "idle": 0, "locked": 0},
            {"t": now - 630, "ip": "192.0.2.42", "user": "EXAMPLE\\pat", "app": "msedge.exe", "active": 1000, "idle": 0, "locked": 0, "browser": True},
            {"t": now - 620, "ip": "192.0.2.42", "user": "EXAMPLE\\pat", "app": "", "active": 0, "idle": 0, "locked": 600},
            {"t": now - 610, "ip": "192.0.2.99", "user": "EXAMPLE\\sam", "app": "steam.exe", "active": 999, "idle": 0, "locked": 0},
        ]
        with open(tmp + "/logs/apps.jsonl", "w") as f:
            f.write("\n".join(json.dumps(e) for e in ag) + "\n")
        r = (await c.get("/api/person/usage", params=q)).json()["work"]
        check("programs count too: Office work, a game not, an unknown program and unexplained browser time neutral",
              r["secs"] == {"work": 1260, "neutral": 620, "not": 1020}, r["secs"])
        check("idle and locked time are kept apart", r["idle"] == 100 and r["locked"] == 600, (r["idle"], r["locked"]))
        by = {a["app"]: a for a in r["apps"]}
        check("programs say why", by["excel.exe"]["category"] == "office" and by["excel.exe"]["why"] == "category"
              and by["erp9.exe"]["category"] is None, by)
        check("browser time with no page reported is one Neutral row", by.get(worktime.BROWSER_ROW, {}).get("secs") == 220, by)
        check("someone else's programs are left out", "steam.exe" in by and by["steam.exe"]["secs"] == 300, by.get("steam.exe"))
        check("both sources flagged", r["agent"] and r["browser"])
        st = await c.post("/api/worktime/Office/app", json={"app": "Steam.exe", "mark": "work"})
        check("count a program as work", st.status_code == 200 and st.json()["work_apps"] == ["steam.exe"], st.text)
        r = (await c.get("/api/person/usage", params=q)).json()["work"]
        check("...and it counts", r["secs"]["work"] == 1560 and r["secs"]["not"] == 720, r["secs"])
        st = await c.put("/api/appcat", json={"app": "ERP9", "category": "business"})
        check("put a program in the catalogue (.exe added)", st.status_code == 200 and st.json() == {"app": "erp9.exe", "category": "business", "source": "yours"}, st.text)
        r = (await c.get("/api/person/usage", params=q)).json()["work"]
        check("...and its kind counts as work", r["secs"] == {"work": 1960, "neutral": 220, "not": 720}, r["secs"])
        st = await c.put("/api/worktime/Office", json={"marks": {}, "work_sites": [], "not_sites": [], "app_marks": {"business": "not"}})
        check("a group's program kinds can be marked", st.status_code == 200 and st.json()["app_marks"]["business"] == "not"
              and st.json()["work_apps"] == ["steam.exe"], st.text)
        st = await c.put("/api/worktime/Office", json={"marks": {}, "work_sites": [], "not_sites": []})
        check("saving without program fields keeps them", st.json()["app_marks"]["business"] == "not" and st.json()["work_apps"] == ["steam.exe"], st.text)
        cat = (await c.get("/api/appcat")).json()
        seen = {a["app"]: a for a in cat["apps"]}
        check("the catalogue lists the programs seen, with time and where the kind came from",
              seen["excel.exe"]["source"] == "built-in" and seen["excel.exe"]["active"] == 1200 and seen["excel.exe"]["pcs"] == 1
              and seen["erp9.exe"]["source"] == "yours", seen)
        check("a bad kind is refused", (await c.put("/api/appcat", json={"app": "x.exe", "category": "fun"})).status_code == 422)
        check("a bad name is refused", (await c.put("/api/appcat", json={"app": "a/b<c", "category": "office"})).status_code == 422)
        st = await c.put("/api/appcat", json={"app": "excel.exe", "category": "games"})
        st = await c.put("/api/appcat", json={"app": "excel.exe", "category": ""})
        check("back to the built-in kind", st.json() == {"app": "excel.exe", "category": "office", "source": "built-in"}, st.text)
        check("a bad program mark is refused", (await c.post("/api/worktime/Office/app", json={"app": "x.exe", "mark": "maybe"})).status_code == 422)
    with open(auth.ADMIN_LOG) as f:
        log = [json.loads(x) for x in f]
    check("changes go in the Admin log", any(x["action"] == "worktime-site" and x["site"] == "news.example" for x in log)
          and any(x["action"] == "worktime-settings" for x in log))


import asyncio  # noqa: E402
asyncio.run(main())
sys.exit(1 if fails else 0)
