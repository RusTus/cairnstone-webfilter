#!/usr/bin/env python3
"""The Windows agent's box side (agent.py): settings, enrolment with the token, reports with each PC's own key,
turning a PC off, Agent silent, the Apps view. In-process, no server. Usage: test_agent.py"""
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
with open(tmp + "/agent/wsa-agent-amd64.exe", "wb") as f:
    f.write(b"MZ fake program")
with open(tmp + "/agent/version", "w") as f:
    f.write("1.0.42\n")
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1", WSA_AGENT_DIR=tmp + "/agent")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from wsaweb import agent, auth  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


app = FastAPI()
app.include_router(agent.router)
app.dependency_overrides[auth.current_user] = lambda: "admin1"
app.dependency_overrides[auth.admin_user] = lambda: "admin1"


def report(t, user="EXAMPLE\\pat"):
    # the shape the Go agent sends (agent/internal/client: Report, SessionReport, report.Record)
    return {"computer": "PC-0042", "version": "1.0.42", "sessions": [{"user": user, "records": [
        {"t": t, "app": "excel.exe", "path": "C:\\Program Files\\Office\\EXCEL.EXE", "title": "Budget  2027.xlsx",
         "active": 50, "idle": 10, "locked": 0},
        {"t": t, "app": "msedge.exe", "title": "News", "active": 20, "idle": 0, "locked": 0, "browser": True},
        {"t": t + 60, "app": "", "active": 0, "idle": 0, "locked": 60},
        {"t": t, "app": "bad/../name", "active": 60},
        {"t": t - 30 * 86400, "app": "old.exe", "active": 60},
        {"t": t, "app": "excel.exe", "active": 9999, "idle": -5, "locked": "x"}]}]}


async def main():
    tr = httpx.ASGITransport(app=app, client=("192.0.2.42", 50000))
    async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
        st = await c.post("/api/agent/enrol", json={"computer": "PC-0042"}, headers={"X-WSA-Agent-Token": "x"})
        check("enrolment refused while the agent is off", st.status_code == 403)
        st = await c.put("/api/agent", json={"enabled": True, "box": "http://filter.example.com"})
        check("the box's address must be https", st.status_code == 422)
        st = await c.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com/", "silent_days": 2})
        check("turn it on", st.status_code == 200 and st.json()["box"] == "https://filter.example.com", st.text)
        g = (await c.get("/api/agent", headers={"host": "filter.example.com"})).json()
        tok = g["token"]
        check("turning it on makes an enrolment token", len(tok) > 20)
        check("the programs this box can hand out", g["programs"].get("amd64", {}).get("version") == "1.0.42"
              and "arm64" not in g["programs"], g["programs"])
        check("the address PCs probably use is suggested", g["suggested_box"] == "https://filter.example.com", g)

        st = await c.post("/api/agent/enrol", json={"computer": "PC-0042", "version": "1.0.42"}, headers={"X-WSA-Agent-Token": "nope"})
        check("a wrong token is refused", st.status_code == 403)
        st = await c.post("/api/agent/enrol", json={"computer": "PC-0042", "version": "1.0.42"}, headers={"X-WSA-Agent-Token": tok})
        e = st.json()
        check("enrol: the PC's own id and key, and whether to send titles", st.status_code == 200 and len(e["id"]) == 32
              and e["key"] and e["titles"] is True, st.text)
        pid, key = e["id"], e["key"]
        stored = json.load(open(tmp + "/state/agent-pcs.json"))[pid]
        check("only a hash of the key is kept", stored["key"] != key and len(stored["key"]) == 64)

        now = int(time.time())
        t = now - now % 60 - 120
        h = {"X-WSA-Agent": pid, "X-WSA-Key": key}
        st = await c.post("/api/agent/events", json=report(t), headers={"X-WSA-Agent": pid, "X-WSA-Key": "wrong"})
        check("a wrong key is refused (the agent enrols again)", st.status_code == 401)
        st = await c.post("/api/agent/events", json=report(t), headers=h)
        check("a report is kept", st.status_code == 200 and st.json()["kept"] == 4, st.text)
        lines = [json.loads(x) for x in open(tmp + "/logs/apps.jsonl")]
        xl = lines[0]
        check("each line: the address, PC, computer and user", xl["ip"] == "192.0.2.42" and xl["pc"] == pid
              and xl["computer"] == "PC-0042" and xl["user"] == "EXAMPLE\\pat" and xl["active"] == 50, xl)
        check("titles kept, spaces tidied", xl["title"] == "Budget 2027.xlsx", xl)
        check("a bad program name and old minutes are dropped", not any(x["app"] in ("bad/../name", "old.exe") for x in lines))
        check("numbers are kept in range", lines[3]["active"] == 60 and lines[3]["idle"] == 0 and lines[3]["locked"] == 0, lines[3])

        st = await c.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com", "titles": False})
        st = await c.post("/api/agent/events", json=report(t - 600), headers=h)
        check("titles off: the agent is told, and none are kept", st.json()["titles"] is False
              and not any("title" in json.loads(x) for x in list(open(tmp + "/logs/apps.jsonl"))[4:]))

        a = (await c.get("/api/agent/apps?hours=24&ip=192.0.2.42")).json()
        top = a["apps"][0]
        check("apps on a device: time per program", top["app"] == "excel.exe" and top["active"] == 220 and top["idle"] == 20, a["apps"])
        check("...the newest titles behind it", top["titles"][0]["title"] == "Budget 2027.xlsx", top)
        check("...locked time and the people", a["totals"]["locked"] == 120 and a["users"][0]["user"] == "EXAMPLE\\pat", a)
        check("...and the PC", a["pcs"][0]["computer"] == "PC-0042" and a["pcs"][0]["version"] == "1.0.42", a["pcs"])
        b = (await c.get("/api/agent/apps?hours=24&ip=192.0.2.99")).json()
        check("another device has none", not b["apps"] and not b["pcs"])

        check("not silent after a report", not agent.pc_list()[0]["silent"])
        check("silent after the set days", agent.pc_list(time.time() + 3 * 86400)[0]["silent"])

        st = await c.put(f"/api/agent/pcs/{pid}", json={"off": True})
        st = await c.post("/api/agent/events", json=report(t), headers=h)
        check("a PC turned off is refused", st.status_code == 403)
        check("...and does not show as silent", not agent.pc_list(time.time() + 9 * 86400)[0]["silent"])
        await c.put(f"/api/agent/pcs/{pid}", json={"off": False})

        old = tok
        tok = (await c.post("/api/agent/token")).json()["token"]
        st = await c.post("/api/agent/enrol", json={"computer": "PC-2"}, headers={"X-WSA-Agent-Token": old})
        check("a new token: the old one enrols no more", st.status_code == 403 and tok != old)
        st = await c.post("/api/agent/events", json=report(t), headers=h)
        check("...enrolled PCs keep working", st.status_code == 200)

        st = await c.get("/api/agent/startup.cmd")
        check("the startup script carries the address and the token", st.status_code == 200
              and f"install --box https://filter.example.com --token {tok}" in st.text and "\r\n" in st.text, st.text)
        st = await c.get("/api/agent/download/amd64")
        check("the program downloads", st.status_code == 200 and st.content == b"MZ fake program")
        check("a missing program is a 404", (await c.get("/api/agent/download/arm64")).status_code == 404)

        st = await c.delete(f"/api/agent/pcs/{pid}")
        st = await c.post("/api/agent/events", json=report(t), headers=h)
        check("a forgotten PC must enrol again", st.status_code == 401)
    log = [json.loads(x) for x in open(auth.ADMIN_LOG)]
    check("changes go in the Admin log", {"agent-settings", "agent-token", "agent-pc-off", "agent-download",
                                          "agent-pc-forget"} <= {x["action"] for x in log})


asyncio.run(main())
sys.exit(1 if fails else 0)
