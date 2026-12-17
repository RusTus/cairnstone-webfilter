#!/usr/bin/env python3
"""Screenshots from the agent (shots.py): off unless turned on per policy group or a screenshot group (PCs by name,
people by user name or AD group; the higher group wins, else the policy group), what is never kept (excluded programs,
excluded sites and categories, private windows, browser pages not known), keeping times per group and per person,
the disk cap, and viewing with a reason. In-process, no server. Usage: test_shots.py"""
import asyncio
import base64
import json
import os
import stat
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
for d in ("state", "logs", "shots"):
    os.makedirs(os.path.join(tmp, d))
with open(tmp + "/filter.toml", "w") as f:
    f.write('[[group]]\nname = "Office"\nsubnets = ["192.0.2.0/25"]\n\n'
            '[[group]]\nname = "Everyone"\nsubnets = ["0.0.0.0/0"]\n')
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1", WSA_FILTER=tmp + "/filter.toml",
                  WSA_HISTORY_DB=tmp + "/state/history.db", WSA_SHOT_DIR=tmp + "/shots")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from wsaweb import agent, auth, history, review, shots  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


review._groups_of_clients = lambda: {"192.0.2.42": "Office", "192.0.2.200": "Everyone"}
from wsaweb import awayblock  # noqa: E402
awayblock._group_by_address = lambda ip: None   # no filter here: the group of the PC's lookups
app = FastAPI()
app.include_router(agent.router)
app.include_router(shots.router)
app.dependency_overrides[auth.current_user] = lambda: "admin1"
app.dependency_overrides[auth.admin_user] = lambda: "admin1"

now = int(time.time())
h = now - now % 3600
db = history.connect()
db.execute("INSERT INTO hourly (hour, client, site, user, category, lookups) VALUES (?,?,?,?,?,?)",
           (h, "192.0.2.42", "bank.example", "EXAMPLE\\pat", "banking", 3))
db.commit()
db.close()
JPEG = base64.b64encode(b"\xff\xd8\xff\xe0" + b"0" * 2000).decode()


def shot(t, app="excel.exe", user="EXAMPLE\\pat", jpeg=JPEG):
    # the shape the Go agent sends (agent/internal/client: Shot)
    return {"t": t, "user": user, "app": app, "title": "Budget  2027.xlsx - Excel", "jpeg": jpeg}


def files():
    return sorted(n for _, _, fs in os.walk(tmp + "/shots") for n in fs if n.endswith(".jpg"))


async def main():
    a = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("192.0.2.42", 50000)), base_url="http://t")
    b = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("192.0.2.200", 50000)), base_url="http://t")
    await a.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com", "titles": True})
    tok = (await a.get("/api/agent")).json()["token"]
    pcs = []
    for c, name in ((a, "PC-0042"), (b, "PC-0200")):
        e = (await c.post("/api/agent/enrol", json={"computer": name}, headers={"X-WSA-Agent-Token": tok})).json()
        pcs.append({"X-WSA-Agent": e["id"], "X-WSA-Key": e["key"]})
    ha, hb = pcs
    rep = {"computer": "PC-0042", "version": "1", "sessions": []}

    r = (await a.post("/api/agent/events", json=rep, headers=ha)).json()
    check("off by default: the agent is told nothing", r["shots"] == {}, r)
    st = await a.post("/api/agent/shot", json=shot(now - 60), headers=ha)
    check("off: a screenshot is refused (the agent drops it)", st.status_code == 403 and files() == [], st.text)

    g = (await a.get("/api/shots/settings")).json()
    check("settings: each group off, every 10 minutes, kept 14 days, notice on", g["groups"]["Office"] ==
          {"on": False, "every": 10, "keep": 14, "notice": True, "switch": False, "switch_after": 30, "switch_cap": 12,
           "first_not": False, "stay": 0, "words": False} and "keepass.exe" in g["exclude_apps"]
          and "banking" in g["exclude_cats"], g)
    base = {k: g[k] for k in ("notice_text", "exclude_apps", "exclude_sites", "exclude_cats", "cap_mb")}
    st = await a.put("/api/shots/settings", json={**base, "groups": {"Office": {"on": True, "every": 7}}})
    check("every 5, 10, 15 or 30 minutes only", st.status_code == 422)
    st = await a.put("/api/shots/settings", json={**base, "groups": {"Nope": {"on": True}}})
    check("an unknown group is refused", st.status_code == 422)
    st = await a.put("/api/shots/settings", json={**base, "exclude_cats": ["fun"]})
    check("an unknown category is refused", st.status_code == 422)
    st = await a.put("/api/shots/settings", json={**base, "groups": {"Office": {"on": True, "every": 15, "keep": 14}}})
    check("turn them on for one group", st.status_code == 200 and st.json()["groups"]["Office"]["on"], st.text)

    r = (await a.post("/api/agent/events", json=rep, headers=ha)).json()
    check("the agent is told: how often, the notice, the excluded programs", r["shots"]["every"] == 900
          and "screenshot" in r["shots"]["notice"] and "keepass.exe" in r["shots"]["exclude"], r)
    check("on a switch off: not told", "switch" not in r["shots"], r)
    st = await a.put("/api/shots/settings", json={**base, "groups": {"Office": {"on": True, "every": 15, "switch": True, "switch_after": 45}}})
    check("on a switch: after 15, 30 or 60 seconds only", st.status_code == 422)
    st = await a.put("/api/shots/settings", json={**base, "groups": {"Office": {"on": True, "every": 15, "keep": 14, "switch": True,
                                                                               "switch_after": 15, "switch_cap": 20}}})
    check("on a switch turned on", st.status_code == 200 and st.json()["groups"]["Office"]["switch"], st.text)
    r = (await a.post("/api/agent/events", json=rep, headers=ha)).json()
    check("the agent is told: after 15 s, up to 20 an hour", r["shots"].get("switch") == 15 and r["shots"].get("switch_cap") == 20, r)
    check("the notice says so (the box's own words)", "move to another program" in r["shots"]["notice"], r["shots"]["notice"])
    st = await a.put("/api/shots/settings", json={**base, "notice_text": "Our own words about screenshots.", "groups": {"Office": {
        "on": True, "every": 15, "keep": 14, "switch": True, "switch_after": 15, "switch_cap": 20}}})
    r = (await a.post("/api/agent/events", json=rep, headers=ha)).json()
    check("...but never over the administrator's own words", r["shots"]["notice"] == "Our own words about screenshots.", r["shots"]["notice"])
    await a.put("/api/shots/settings", json={**base, "groups": {"Office": {"on": True, "every": 15, "keep": 14}}})
    r = (await b.post("/api/agent/events", json=rep, headers=hb)).json()
    check("a PC in another group: still off", r["shots"] == {}, r)
    awayblock._group_by_address = lambda ip: "Office"   # the filter says Office (its lookups go through a DC)
    r = (await b.post("/api/agent/events", json=rep, headers=hb)).json()
    check("the filter's own group comes first", r["shots"].get("every") == 900, r)
    pcs = (await a.get("/api/agent")).json()["pcs"]
    check("the PCs list shows each PC's group and screenshots", all(p["shots"] == {"group": "Office", "on": True, "sgroup": ""} for p in pcs), pcs)
    awayblock._group_by_address = lambda ip: None   # the filter not answering: the group of its lookups
    r = (await b.post("/api/agent/events", json=rep, headers=hb)).json()
    st = await b.post("/api/agent/shot", json=shot(now - 60, user="EXAMPLE\\sam"), headers=hb)
    check("...and its screenshots refused", st.status_code == 403)

    st = await a.post("/api/agent/shot", json=shot(now - 600), headers=ha)
    check("kept: a program not excluded", st.status_code == 200 and st.json() == {"kept": True} and len(files()) == 1, st.text)
    path = os.path.join(tmp, "shots", time.strftime("%Y-%m-%d", time.localtime(now - 600)), files()[0])
    check("readable by root only", stat.S_IMODE(os.stat(path).st_mode) == 0o600
          and stat.S_IMODE(os.stat(tmp + "/shots").st_mode) == 0o700)
    st = await a.post("/api/agent/shot", json=shot(now - 500, app="KeePass.exe"), headers=ha)
    check("not kept: an excluded program", st.json() == {"kept": False, "why": "excluded program"} and len(files()) == 1, st.text)
    st = await a.post("/api/agent/shot", json=shot(now - 400, app="msedge.exe"), headers=ha)
    check("not kept: a browser with no page reported", st.json()["why"] == "browser page not known", st.text)

    ev = [{"k": "active", "t": now - 300, "secs": 60, "ip": "192.0.2.42", "user": "pat", "url": "https://docs.example.org/x"},
          {"k": "active", "t": now - 200, "secs": 30, "ip": "192.0.2.42", "user": "pat", "url": "https://mail.google.com/u/0"},
          {"k": "active", "t": now - 100, "secs": 30, "ip": "192.0.2.42", "user": "pat", "url": "https://www.bank.example/acct"},
          {"k": "nav", "t": now - 1000, "ip": "192.0.2.42", "user": "pat", "url": "https://filter.example.com/#/dashboard"},
          {"k": "nav", "t": now - 1500, "ip": "192.0.2.42", "user": "pat", "url": "https://news.example/", "incog": True}]
    with open(tmp + "/logs/pages.jsonl", "w") as f:
        f.write("".join(json.dumps(e) + "\n" for e in ev))
    for t, want in ((now - 310, True), (now - 200, "excluded site"), (now - 100, "excluded category"),
                    (now - 1000, "excluded site"), (now - 1500, "private window")):
        st = (await a.post("/api/agent/shot", json=shot(t, app="msedge.exe"), headers=ha)).json()
        check(f"browser: {want if want is not True else 'a page not excluded is kept'}",
              st == {"kept": True} if want is True else st == {"kept": False, "why": want}, st)
    check("only what is kept is written", len(files()) == 2, files())

    st = await a.post("/api/agent/shot", json=shot(now - 60, jpeg=base64.b64encode(b"GIF89a....").decode()), headers=ha)
    check("not a JPEG: refused", st.status_code == 422)
    st = await a.post("/api/agent/shot", json=shot(now - 60), headers={**ha, "X-WSA-Key": "wrong"})
    check("a wrong key: 401", st.status_code == 401)
    st = await a.post("/api/agent/shot", json=shot(now - 5 * 86400), headers=ha)
    check("too old: not kept", st.json() == {"kept": False, "why": "too old"})
    t = (await a.get("/api/shots/settings")).json()["tally"]
    whys = {n["why"]: n["count"] for n in t["not_kept"]}
    check("the settings say what arrived and why some were not kept",
          t["kept"] == 2 and t["arrived"] == t["kept"] + sum(whys.values()) and whys.get("browser page not known", 0) >= 1
          and whys.get("too old") == 1 and whys.get("excluded program") == 1, t)

    st = await a.get("/api/shots", params={"person": "pat", "reason": "short"})
    check("looking needs a reason", st.status_code == 422)
    r = (await a.get("/api/shots", params={"person": "pat", "reason": "Manager asked, ticket 12"})).json()
    check("one person's screenshots, newest first, any spelling of the name", r["count"] == 2
          and r["shots"][0]["t"] > r["shots"][1]["t"] and r["shots"][1]["title"] == "Budget 2027.xlsx - Excel"
          and r["keep"] == {"Office": 14} and r["own_keep"] is None, r)
    sid = r["shots"][0]["id"]
    dip = r["shots"][0]["ip"]
    c = (await a.get("/api/shots/device/count", params={"ip": dip, "hours": 24})).json()
    check("a device page: the number of screenshots, without a reason", c["count"] == 2 and c["people"], c)
    check("...none for another device", (await a.get("/api/shots/device/count", params={"ip": "198.51.100.9"})).json()["count"] == 0)
    st = await a.get("/api/shots/device", params={"ip": dip, "reason": "short"})
    check("...looking at them needs a reason", st.status_code == 422)
    dr = (await a.get("/api/shots/device", params={"ip": dip, "hours": 24, "reason": "Manager asked, ticket 13"})).json()
    check("...then the device's screenshots, newest first", dr["count"] == 2 and dr["shots"][0]["t"] > dr["shots"][1]["t"], dr)
    from wsaweb.adminlog import _tail
    check("...and the look is in the Admin log with the reason",
          any(x.get("action") == "device-shots" and x.get("reason") == "Manager asked, ticket 13" for x in _tail()))
    st = await a.get(f"/api/shots/{sid}.jpg")
    check("the picture", st.status_code == 200 and st.content.startswith(b"\xff\xd8\xff")
          and st.headers["content-type"] == "image/jpeg")
    check("a made-up id: 404", (await a.get("/api/shots/" + "0" * 24 + ".jpg")).status_code == 404
          and (await a.get("/api/shots/..%2Fx.jpg")).status_code == 404)

    shots.prune(now + 5 * 86400, force=True)
    check("kept for the group's days", len(files()) == 2)
    st = await a.put("/api/shots/person", json={"person": "EXAMPLE\\Pat", "days": 2})
    check("a person's own keeping time", st.status_code == 200)
    shots.prune(now + 3 * 86400, force=True)
    check("...and they go after it", files() == [] and shots._index() == [], files())

    for t in (now - 120, now - 60):
        await a.post("/api/agent/shot", json=shot(t), headers=ha)
    idx = shots._index()
    idx[0]["size"] = 150 << 20
    shots._rewrite(idx)
    await a.put("/api/shots/settings", json={**base, "cap_mb": 100, "groups": {"Office": {"on": True, "every": 15}}})
    left = shots._index()
    check("the disk cap drops the oldest first", len(left) == 1 and left[0]["t"] == now - 60, left)
    st = await a.delete(f"/api/shots/{left[0]['id']}")
    check("delete one", st.status_code == 200 and shots._index() == [] and files() == [])

    st = await a.put("/api/shots/settings", json={**base, "groups": {"Office": {"on": False}}})
    r = (await a.post("/api/agent/events", json=rep, headers=ha)).json()
    check("turned off again: the agent is told", r["shots"] == {})
    with open(auth.ADMIN_LOG) as f:
        log = [json.loads(x) for x in f]
    acts = {x["action"] for x in log}
    check("the Admin log has the settings, the looks with their reason, keeping times and deletes",
          {"shots-settings", "person-shots", "shots-keep", "shot-delete"} <= acts
          and any(x["action"] == "person-shots" and x["reason"] == "Manager asked, ticket 12" for x in log), acts)
    await a.put("/api/shots/settings", json={**base, "groups": {"Office": {"on": True, "every": 15, "keep": 14}}})
    st = await a.post("/api/agent/shot", json={**shot(int(time.time()) - 30), "why": "switch"}, headers=ha)
    idx = [json.loads(ln) for ln in open(os.path.join(tmp, "shots", "index.jsonl"))]
    check("taken on a switch: kept with why", st.json() == {"kept": True} and idx[-1].get("why") == "switch"
          and all("why" not in x for x in idx[:-1]), (st.text, idx))
    # ---- screenshot groups ----
    awayblock._group_by_address = lambda ip: None   # PC-0200 in Everyone again (screenshots off there)
    from wsaweb import agentident
    sess = lambda u, pc="PC-0042": {**rep, "computer": pc, "sessions": [{"user": u, "records": []}]}  # noqa: E731
    sg = lambda name, **k: {"name": name, "pcs": [], "users": [], "ad": [], "every": 10, "keep": 14, **k}  # noqa: E731
    off = {"Office": {"on": False}}
    st = await a.put("/api/shots/settings", json={**base, "groups": off, "sgroups": [sg("Empty")]})
    check("a screenshot group needs a PC, person or AD group", st.status_code == 422, st.text)
    st = await a.put("/api/shots/settings", json={**base, "groups": off, "sgroups": [sg("Twice", pcs=["A"]), sg("twice", pcs=["B"])]})
    check("two screenshot groups of the same name are refused", st.status_code == 422, st.text)
    st = await a.put("/api/shots/settings", json={**base, "groups": off, "sgroups": [sg("Odd", pcs=["A"], every=7)]})
    check("a screenshot group's settings from the lists only", st.status_code == 422, st.text)
    st = await a.put("/api/shots/settings", json={**base, "groups": off, "sgroups": [
        sg("Under review", pcs=["pc-02*"], every=5, keep=3), sg("People", users=["pat"], every=30),
        sg("By AD", ad=["Screenshot Review"], every=15)]})
    check("screenshot groups saved, in order", st.status_code == 200
          and [g["name"] for g in st.json()["sgroups"]] == ["Under review", "People", "By AD"], st.text)
    first_id = [json.loads(x) for x in open(auth.ADMIN_LOG)][-1].get("id")
    r = (await b.post("/api/agent/events", json=sess("EXAMPLE\\lee", "PC-0200"), headers=hb)).json()
    check("by PC name (a pattern): on, with its group's settings, though the PC's policy group is off",
          r["shots"].get("every") == 300, r)
    r = (await a.post("/api/agent/events", json=sess("EXAMPLE\\lee"), headers=ha)).json()
    check("a PC and person in no screenshot group: the policy group's (off)", r["shots"] == {}, r)
    r = (await a.post("/api/agent/events", json=sess("EXAMPLE\\Pat"), headers=ha)).json()
    check("by person (any PC, domain and case aside)", r["shots"].get("every") == 1800, r)
    r = (await b.post("/api/agent/events", json=sess("EXAMPLE\\pat", "PC-0200"), headers=hb)).json()
    check("in two: the higher group wins", r["shots"].get("every") == 300, r)
    pcs = {p["computer"]: p for p in (await a.get("/api/agent")).json()["pcs"]}
    check("the PCs list says which screenshot group", pcs["PC-0200"]["shots"].get("sgroup") == "Under review"
          and pcs["PC-0200"]["shots"]["on"], pcs["PC-0200"]["shots"])
    agentident._GROUPS["sam"] = (time.time(), ["Domain Users", "Screenshot Review"])
    r = (await a.post("/api/agent/events", json=sess("EXAMPLE\\sam"), headers=ha)).json()
    check("by AD group", r["shots"].get("every") == 900, r)
    before = len(shots._index())
    st = await a.post("/api/agent/shot", json=shot(int(time.time()) - 20, user="EXAMPLE\\sam"), headers=ha)
    e = shots._index()[-1]
    check("a screenshot of a person in a screenshot group is kept, with that group", st.json() == {"kept": True}
          and e.get("sgroup") == "By AD" and e["group"] == "Office" and len(shots._index()) == before + 1, (st.text, e))
    st = await a.post("/api/agent/shot", json=shot(int(time.time()) - 20, user="EXAMPLE\\lee"), headers=ha)
    check("on the same PC, another person in no screenshot group: refused", st.status_code == 403, st.text)
    await b.post("/api/agent/shot", json=shot(int(time.time()) - 20, user="EXAMPLE\\lee"), headers=hb)
    check("kept for the screenshot group's days (3)", shots.keep_days(shots._index()[-1], shots._load()) == 3)
    r = (await a.get("/api/shots", params={"person": "EXAMPLE\\sam", "reason": "Reviewing the new screenshot groups"})).json()
    check("the person's page says which screenshot group", r["sgroup"] == "By AD" and "By AD (screenshot group)" in r["keep"], r)
    # undo from the Admin log: only the newest change
    st = await a.put("/api/shots/settings", json={**base, "groups": off, "sgroups": [sg("People", users=["pat"], every=30)]})
    log = [json.loads(x) for x in open(auth.ADMIN_LOG)]
    last = log[-1]
    check("the change is in the Admin log, with what changed", last["action"] == "shots-settings" and last.get("id")
          and "Under review: removed" in last["screenshot_groups"] and "By AD: removed" in last["screenshot_groups"], last)
    st = await a.post("/api/shots/revert", json={"id": first_id})
    check("an older change is not undone over a newer one", st.status_code == 409, st.text)
    st = await a.post("/api/shots/revert", json={"id": last["id"]})
    g = (await a.get("/api/shots/settings")).json()
    check("undo: the screenshot groups as they were", st.status_code == 200
          and [x["name"] for x in g["sgroups"]] == ["Under review", "People", "By AD"], (st.text, g["sgroups"]))
    st = await a.post("/api/shots/revert", json={"id": last["id"]})
    check("... once", st.status_code == 409, st.text)
    st = await a.put("/api/shots/settings", json={**base, "groups": off, "sgroups": []})
    r = (await b.post("/api/agent/events", json=sess("EXAMPLE\\lee", "PC-0200"), headers=hb)).json()
    check("screenshot groups removed: the policy group's again (off)", r["shots"] == {}, r)
    await a.aclose()
    await b.aclose()


asyncio.run(main())

# the box's web service runs sandboxed (ProtectSystem=strict): every folder the web UI writes must be writable there
# (the screenshot folder was not, and every screenshot was refused)
import re  # noqa: E402
unit = open(os.path.join(here, "..", "..", "systemd", "wsa-web.service")).read()
writable = ["/var/lib/" + w for w in re.search(r"^StateDirectory=(.*)$", unit, re.M).group(1).split()] + \
    [w.lstrip("-") for w in re.search(r"^ReadWritePaths=(.*)$", unit, re.M).group(1).split()]
src = "".join(open(os.path.join(here, "..", "wsaweb", f)).read() for f in os.listdir(os.path.join(here, "..", "wsaweb"))
              if f.endswith(".py"))
for d in sorted(set(re.findall(r'"(/var/lib/wsa/[a-z-]+)[/"]', src)) - {"/var/lib/wsa/sense"}):   # sense: read only
    check("writable in the web service's sandbox: " + d, any(d == w or d.startswith(w + "/") for w in writable), writable)
sys.exit(1 if fails else 0)
