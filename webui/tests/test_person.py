#!/usr/bin/env python3
"""Usage for a person (person.py): hours with use, sites, categories, blocks, days and devices for one signed-in
person, only with a reason, which goes in the Admin log. In-process, no server. Usage: test_person.py"""
import asyncio
import json
import os
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
for d in ("state", "logs"):
    os.makedirs(os.path.join(tmp, d))
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1",
                  WSA_HISTORY_DB=tmp + "/state/history.db")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from wsaweb import auth, devices, history, person  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


class FakeIdent:
    def admin_name(self, ip):
        return "PC-0042" if ip == "10.0.0.42" else None

    def auto_name(self, ip):
        return None


devices.Ident = FakeIdent
app = FastAPI()
app.include_router(person.router)
app.dependency_overrides[auth.current_user] = lambda: "helpdesk1"

now = int(time.time())
h = now - now % 3600
rows = [  # hour, client, site, user, category, lookups, blocks, warns, continues, bytes
    (h - 3600, "10.0.0.42", "news.example", "SCHOOL\\pat", "news", 30, 0, 0, 0, 1000),
    (h - 7200, "10.0.0.42", "news.example", "SCHOOL\\pat", "news", 10, 0, 0, 0, 500),
    (h - 7200, "10.0.0.42", "games.example", "SCHOOL\\pat", "games", 4, 4, 0, 0, 0),
    (h - 7200, "10.0.0.43", "video.example", "SCHOOL\\pat", "streaming", 8, 0, 2, 1, 9000),
    (h - 3600, "10.0.0.50", "news.example", "SCHOOL\\sam", "news", 99, 0, 0, 0, 0),
    (h - 20 * 86400, "10.0.0.42", "old.example", "SCHOOL\\pat", "", 5, 0, 0, 0, 0),
]
db = history.connect()
db.executemany("INSERT INTO hourly (hour, client, site, user, category, lookups, blocks, warns, continues, bytes) "
               "VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
db.commit()
db.close()


async def get(path):
    tr = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=tr, base_url="https://filter.example.com") as c:
        r = await c.get(path)
        return r.status_code, r.json()


def run(path):
    return asyncio.run(get(path))


st, r = run("/api/person/usage?person=SCHOOL%5Cpat&days=7")
check("no reason, no report", st == 422, (st, r))
st, r = run("/api/person/usage?person=SCHOOL%5Cpat&days=7&reason=short")
check("...nor a too short one", st == 422, st)
st, r = run("/api/person/usage?person=SCHOOL%5Cpat&days=7&reason=Their+manager+asked%2C+ticket+1234")
t = r.get("totals", {})
check("the person's own use only, in the period", st == 200 and t["lookups"] == 52 and t["hours"] == 2 and t["devices"] == 2
      and t["blocks"] == 6, r)
check("...sites by hours with use, blocked-only sites left out", [x["site"] for x in r["sites"]] == ["news.example", "video.example"]
      and r["sites"][0]["hours"] == 2, r["sites"])
check("...what was blocked or warned, and whether they went on", {x["site"]: (x["attempts"], x["continued"]) for x in r["blocked"]}
      == {"games.example": (4, 0), "video.example": (2, 1)}, r["blocked"])
check("...by category", r["categories"][0] == {"category": "news", "hours": 2, "lookups": 40}, r["categories"])
check("...devices, named", r["devices"][0] == {"ip": "10.0.0.42", "hours": 2, "name": "PC-0042"}, r["devices"])
check("...by day", sum(d["lookups"] for d in r["days"]) == 52, r["days"])
with open(os.path.join(tmp, "logs", "admin.jsonl")) as f:
    log = [json.loads(x) for x in f]
check("the Admin log says who looked at whom, and why", log and log[-1]["action"] == "person-usage"
      and log[-1]["user"] == "helpdesk1" and log[-1]["person"] == "SCHOOL\\pat"
      and log[-1]["reason"] == "Their manager asked, ticket 1234" and len(log) == 1, log)
st, r = run("/api/person/people")
check("the people the history knows (names only)", st == 200 and {p["user"] for p in r["people"]} == {"SCHOOL\\pat", "SCHOOL\\sam"}, r)

# one person under two forms of the name (the domain controller says SCHOOL\pat, a browser SCHOOL.EXAMPLE\pat)
db = history.connect()
db.executemany("INSERT INTO hourly (hour, client, site, user, category, lookups, blocks, warns, continues, bytes) "
               "VALUES (?,?,?,?,?,?,?,?,?,?)", [
                   (h - 3600, "10.0.0.42", "wiki.example", "SCHOOL.EXAMPLE\\pat", "reference", 7, 0, 0, 0, 0),
                   (h - 3600, "10.0.0.42", "wiki.example", "SCHOOL\\pattern", "reference", 50, 0, 0, 0, 0),
                   (h - 3600, "10.0.0.42", "wiki.example", "SCHOOL\\p_t", "reference", 60, 0, 0, 0, 0)])
db.commit()
db.close()
st, r = run("/api/person/people")
pats = [p["user"] for p in r["people"] if p["user"].lower().endswith("\\pat")]
check("...one entry per person, whichever form of the name", st == 200 and pats == ["SCHOOL\\pat"], r)
for who in ("SCHOOL%5Cpat", "SCHOOL.EXAMPLE%5Cpat", "pat"):
    st, r = run(f"/api/person/usage?person={who}&days=7&reason=Their+manager+asked%2C+ticket+1234")
    check(f"...and the same use whichever form is asked for ({who})", st == 200 and r["totals"]["lookups"] == 59, r.get("totals"))

# a certificate error is not a category: older lines had one there, newer ones put it in "error"
from wsaweb import activity  # noqa: E402
for line in ('{"t": 1, "client": "10.0.0.42", "sni": "a.example", "action": "bad-certificate", '
             '"category": "invalid peer certificate: UnknownIssuer"}',
             '{"t": 1, "client": "10.0.0.42", "sni": "a.example", "action": "bad-certificate", "category": null, '
             '"error": "invalid peer certificate: UnknownIssuer"}'):
    e = activity.parse_line("conn", line)
    check("a certificate error is not read as a category", e is not None and e.category is None, e)
check("...a real category is kept", activity.parse_line(
    "conn", '{"t": 1, "client": "10.0.0.42", "sni": "a.example", "action": "allow", "category": "news"}').category == "news")
db2 = history.connect()
db2.execute("INSERT OR REPLACE INTO hourly (hour, client, site, user, category, lookups) VALUES (1, '10.0.0.9', 'x.example', "
            "'', 'unexpected end of file', 1)")
db2.execute("DELETE FROM meta WHERE k='error_categories_cleared'")
db2.commit()
db2.close()
db3 = history.connect()
check("...and ones already in the history are cleared once",
      db3.execute("SELECT category FROM hourly WHERE site='x.example'").fetchone()[0] == "", None)
sys.exit(1 if fails else 0)
