#!/usr/bin/env python3
"""The Mac agent's box side (agentmac.py, and agent.py's Same person as): the Terminal install script, the program
only with the token, Mac reports (no Windows update offered), Mac apps in the catalogue. In-process. Usage: test_agentmac.py"""
import asyncio
import hashlib
import os
import subprocess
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

from wsaweb import agent, agentmac, appcat, auth  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


app = FastAPI()
app.include_router(agentmac.router)
app.include_router(agent.router)
app.dependency_overrides[auth.current_user] = lambda: "admin1"
app.dependency_overrides[auth.admin_user] = lambda: "admin1"


async def main():
    tr = httpx.ASGITransport(app=app, client=("192.0.2.43", 50000))
    async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
        st = await c.get("/api/agent/mac/install")
        check("agent off: the script only says why", st.status_code == 200 and "exit 1" in st.text and "turned off" in st.text, st.text)
        await c.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com"})
        tok = (await c.get("/api/agent")).json()["token"]
        st = await c.get("/api/agent/mac/install")
        check("no Mac program yet: says to update the box", "update the box" in st.text and "exit 1" in st.text, st.text)
        check("no Mac program: the page says so", (await c.get("/api/agent")).json()["mac"] is None)
        prog = b"\xcf\xfa\xed\xfe fake universal program"
        with open(tmp + "/agent/wsa-agent-mac", "wb") as f:
            f.write(prog)
        st = await c.get("/api/agent/mac/install")
        s = st.text
        check("the script holds the box and the checksum", "BOX='https://filter.example.com'" in s
              and f"SHA='{hashlib.sha256(prog).hexdigest()}'" in s, s)
        check("no token in the script (it comes as its argument)", tok not in s)
        check("the script checks TLS, the checksum, sudo and the token's shape",
              "--proto =https" in s and "shasum -a 256" in s and 'id -u' in s and "*[!A-Za-z0-9_-]*" in s)
        r = subprocess.run(["sh", "-n"], input=s, text=True, capture_output=True)
        check("the script is valid sh", r.returncode == 0, r.stderr)
        r = subprocess.run(["sh", "-s", "bad;token"], input=s, text=True, capture_output=True)
        check("a token with odd characters stops it", r.returncode == 1 and "enrolment token" in r.stderr, r.stderr)
        m = (await c.get("/api/agent")).json()["mac"]
        check("the page shows the Mac program", m and m["version"] == "1.0.42" and m["size"] == len(prog) and m["signed"] == "", m)
        with open(tmp + "/agent/wsa-agent-mac.signing", "w") as f:
            f.write("certificate\n")
        check("and how CI signed it", (await c.get("/api/agent")).json()["mac"]["signed"] == "certificate")

        st = await c.get("/api/agent/mac/program")
        check("the program needs the token", st.status_code == 403)
        st = await c.get("/api/agent/mac/program", headers={"X-WSA-Agent-Token": tok})
        check("the program with the token", st.status_code == 200 and st.content == prog, st.status_code)

        # a Mac joins and reports
        e = (await c.post("/api/agent/enrol", json={"computer": "MAC-07", "version": "1.0.40"},
                          headers={"X-WSA-Agent-Token": tok})).json()
        hdr = {"X-WSA-Agent": e["id"], "X-WSA-Key": e["key"]}
        t = int(time.time()) // 60 * 60 - 120
        body = {"computer": "MAC-07", "version": "1.0.40", "arch": "mac-arm64", "sessions": [
            {"user": "MAC-07\\patsmith", "records": [
                {"t": t, "app": "microsoft excel.app", "path": "/Applications/Microsoft Excel.app", "active": 50, "idle": 0, "locked": 0},
                {"t": t, "app": "pat's tool & co.app", "active": 5, "idle": 0, "locked": 0}]},
            {"user": "MAC-07\\sam", "screen": "off", "records": [{"t": t, "app": "safari.app", "active": 30, "idle": 0, "locked": 0, "browser": True}]}]}
        st = await c.post("/api/agent/events", json=body, headers=hdr)
        check("a Mac report is kept", st.status_code == 200 and st.json()["kept"] == 3, st.text)
        up = st.json().get("update")
        check("a Mac is offered the Mac program, never the Windows one", up == {"version": "1.0.42", "arch": "mac",
              "sha256": hashlib.sha256(prog).hexdigest(), "size": len(prog)}, st.json())
        dl = await c.get("/api/agent/update/mac", headers=hdr)
        check("the Mac update downloads with the Mac's key", dl.status_code == 200 and dl.content == prog, dl.status_code)
        dl = await c.get("/api/agent/update/mac")
        check("not without it", dl.status_code == 401)
        recs = agent._tail()
        check("an odd character in a Mac app's name is tidied, the time kept",
              any(r["app"] == "pat_s tool _ co.app" and r["active"] == 5 for r in recs), [r["app"] for r in recs])
        g = (await c.get("/api/agent")).json()
        pc = next(p for p in g["pcs"] if p["id"] == e["id"])
        check("the PC shows as a Mac, older than the box's", pc["os"] == "mac" and pc["behind"] is True, pc)
        check("the Screen Recording permission off for one person", pc["screen_off"] == ["MAC-07\\sam"], pc)
        body2 = {**body, "sessions": [{"user": "MAC-07\\sam", "screen": "on", "records": [
            {"t": t + 60, "app": "safari.app", "active": 30, "idle": 0, "locked": 0}]}]}
        await c.post("/api/agent/events", json=body2, headers=hdr)
        pc = next(p for p in (await c.get("/api/agent")).json()["pcs"] if p["id"] == e["id"])
        check("turned on by the person: no longer shown", pc["screen_off"] == [], pc)
        check("the Mac's accounts are offered to join", g["mac_users"] == ["MAC-07\\patsmith", "MAC-07\\sam"], g["mac_users"])

        # same person as
        st = await c.put("/api/agent/same", json={"user": "MAC-07\\patsmith", "person": "EXAMPLE\\psmith"})
        check("joined", st.status_code == 200 and st.json()["same"] == [{"user": "mac-07\\patsmith", "person": "EXAMPLE\\psmith"}], st.text)
        recs = agent._tail()
        check("the records read as the person (past ones too)",
              {r["user"] for r in recs if r["app"] == "microsoft excel.app"} == {"EXAMPLE\\psmith"})
        check("others unchanged", {r["user"] for r in recs if r["app"] == "safari.app"} == {"MAC-07\\sam"})
        g = (await c.get("/api/agent")).json()
        check("a joined account is not offered again", g["mac_users"] == ["MAC-07\\sam"] and len(g["same"]) == 1, g)
        from wsaweb import worktime
        check("Usage for a person finds the Mac's time under the person",
              any(r.get("user") == "EXAMPLE\\psmith" and worktime.norm_user(r["user"]) == "psmith" for r in recs))
        st = await c.put("/api/agent/same", json={"user": "MAC-07\\patsmith", "person": "bad/name"})
        check("a bad person name is refused", st.status_code == 422)
        st = await c.put("/api/agent/same", json={"user": "MAC-07\\patsmith", "person": ""})
        check("undo", st.json()["same"] == [] and {r["user"] for r in agent._tail() if r["app"] == "microsoft excel.app"}
              == {"MAC-07\\patsmith"})

    cat = appcat.table({})
    check("Mac apps in the catalogue", cat.get("microsoft excel.app") == "office" and cat.get("zoom.us.app") == "communication"
          and cat.get("google chrome.app") == "browser" and cat.get("adobe photoshop 2026.app") == "design", len(cat))
    check("a Mac app named by its path", appcat.clean("/Applications/Figma.app") == "figma.app")
    check("a Windows name still gets .exe", appcat.clean("ERP") == "erp.exe")
    from wsaweb import shots
    check("Mac password managers are never kept", shots.why_not("1password.app", 0, "", "", shots.settings({})) == "excluded program")


asyncio.run(main())
print("all Mac agent checks passed" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
