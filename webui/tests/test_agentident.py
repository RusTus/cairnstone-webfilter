#!/usr/bin/env python3
"""The agent's hello (agentident.py): who the PC is, the box's CA in the answer, the agent's CA check, the CA summary
by policy group and its wall line. In-process, no server. Usage: test_agentident.py"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
for d in ("state", "logs", "etc"):
    os.makedirs(os.path.join(tmp, d))
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1", WSA_ETC=tmp + "/etc",
                  WSA_INSPECT_CA=tmp + "/etc/inspect-ca.pem", WSA_INSPECT_CONF=tmp + "/etc/inspect.json",
                  WSA_ASSIGN_FILE=tmp + "/state/assign.json", WSA_FILTER=tmp + "/etc/filter.toml")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from wsaweb import agent, agentident, auth  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def make_ca(path, cn):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", tmp + "/k.pem", "-out", path, "-days", "30", "-subj", "/CN=" + cn,
                    "-addext", "basicConstraints=critical,CA:TRUE"], check=True, capture_output=True)
    fp = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", path], capture_output=True, text=True).stdout
    return fp.strip().split("=", 1)[1]


app = FastAPI()
app.include_router(agent.router)
app.include_router(agentident.router)
app.dependency_overrides[auth.current_user] = lambda: "admin1"
app.dependency_overrides[auth.admin_user] = lambda: "admin1"


async def main():
    tr = httpx.ASGITransport(app=app, client=("192.0.2.42", 50000))
    async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
        await c.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com/"})
        tok = (await c.get("/api/agent")).json()["token"]
        e = (await c.post("/api/agent/enrol", json={"computer": "PC-0042", "version": "1.0.42"}, headers={"X-WSA-Agent-Token": tok})).json()
        h = {"X-WSA-Agent": e["id"], "X-WSA-Key": e["key"]}
        body = {"computer": "PC-0042", "version": "1.0.42", "arch": "amd64", "macs": ["00:00:5E:00:53:42", "nonsense"],
                "ips": ["192.0.2.42", "fe80::1", "x"], "users": ["EXAMPLE\\pat"]}
        st = await c.post("/api/agent/hello", json=body, headers={**h, "X-WSA-Key": "wrong"})
        check("hello: a wrong key is refused", st.status_code == 401)
        st = await c.post("/api/agent/hello", json=body, headers=h)
        check("hello: no CA on the box: none in the answer", st.status_code == 200 and st.json() == {"ca": ""}, st.text)
        r = agentident.at("192.0.2.42")
        check("hello: who the PC is, at the address it spoke from", r and r["computer"] == "PC-0042" and r["users"] == ["EXAMPLE\\pat"]
              and r["macs"] == ["00:00:5e:00:53:42"] and r["ips"] == ["192.0.2.42", "fe80::1"], r)
        check("...fresh for about 10 minutes, then not", agentident.at("192.0.2.42", time.time() + 600) is not None
              and agentident.at("192.0.2.42", time.time() + 700) is None)
        check("...not when another network card is at the address now", agentident.at("192.0.2.42", None, "00:00:5e:00:53:99") is None
              and agentident.at("192.0.2.42", None, "00:00:5e:00:53:42") is not None)
        st = await c.post("/api/agent/hello", content=b"[1]", headers=h)
        check("hello: not understood", st.status_code == 422)

        sha = make_ca(os.environ["WSA_INSPECT_CA"], "Example Inspection CA")
        st = await c.post("/api/agent/hello", json=body, headers=h)
        check("the answer carries the box's CA", "BEGIN CERTIFICATE" in st.json()["ca"])
        check("its fingerprint as the agent sends it", agentident.ca_sha() == sha, (agentident.ca_sha(), sha))
        t = int(time.time()) - 30
        st = await c.post("/api/agent/hello", json={**body, "ca": {"sha256": sha, "result": "no", "why": "Example Inspection CA is not a "
                                                                  "trusted root on this PC", "t": t}}, headers=h)
        s = agentident.ca_state()
        check("the agent's check is kept, by address", s.get("192.0.2.42", {}).get("result") == "no" and s["192.0.2.42"]["t"] == t, s)
        st = await c.post("/api/agent/hello", json={**body, "ca": {"sha256": "nope", "result": "maybe"}}, headers=h)
        check("...a malformed check is ignored (the last one stays)", agentident.ca_state()["192.0.2.42"]["result"] == "no")
        # the PC's policy group (from its reports) and an inspected group
        pcs = agent._pcs()
        pcs[e["id"]]["shots"] = {"group": "Staff", "on": False}
        agent._write(agent.PCS, pcs, ".agent-pcs-")
        with open(os.environ["WSA_INSPECT_CONF"], "w") as f:
            json.dump({"enabled": True, "groups": ["Staff"]}, f)
        sm = agentident.ca_summary()
        g = sm["groups"][0] if sm["groups"] else {}
        check("summary by policy group", g.get("group") == "Staff" and g.get("inspected") and g.get("no") == 1
              and g["pcs"][0]["computer"] == "PC-0042", sm)
        al = agentident.box_alert(int(time.time()))
        check("one wall line for PCs in inspected groups without the CA", len(al) == 1 and al[0]["kind"] == "ca_missing"
              and al[0]["count"] == 1 and al[0]["groups"] == ["Staff"], al)
        st = await c.get("/api/agent/ca")
        check("GET /api/agent/ca", st.status_code == 200 and st.json()["checked"] == 1)
        # the CA changes: the old check no longer counts
        sha2 = make_ca(os.environ["WSA_INSPECT_CA"], "Example Inspection CA 2")
        check("a new CA: the check is of the old one", agentident.ca_state()["192.0.2.42"]["result"] == "old"
              and not agentident.box_alert(int(time.time())), agentident.ca_state())
        await c.post("/api/agent/hello", json={**body, "ca": {"sha256": sha2, "result": "yes", "t": int(time.time())}}, headers=h)
        check("...checked again: installed", agentident.ca_state()["192.0.2.42"]["result"] == "yes")
        with open(os.environ["WSA_INSPECT_CONF"], "w") as f:
            json.dump({"enabled": True, "groups": ["Other"]}, f)
        await c.post("/api/agent/hello", json={**body, "ca": {"sha256": sha2, "result": "incomplete", "t": int(time.time())}}, headers=h)
        check("not in an inspected group: no wall line", not agentident.box_alert(int(time.time())))
        # kept across a restart
        agentident.reset()
        check("kept on disk", agentident.at("192.0.2.42") is not None and agentident.ca_state()["192.0.2.42"]["result"] == "incomplete")
        st = await c.delete("/api/agent/pcs/" + e["id"])
        check("a forgotten PC is forgotten here too", st.status_code == 200 and agentident.at("192.0.2.42") is None)


asyncio.run(main())
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
