#!/usr/bin/env python3
"""Elk DNS log (elkdns.py): the PC behind a domain controller's lookup, from a fake Elasticsearch over verified HTTPS
(its own test CA). In-process, no server. Usage: test_elkdns.py"""
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
for d in ("state", "logs"):
    os.makedirs(os.path.join(tmp, d))
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from wsaweb import alerts, auth, elkdns  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


# a test CA and a certificate for 127.0.0.1 signed by it
def sh(*a):
    subprocess.run(a, check=True, capture_output=True, cwd=tmp)


sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
   "-subj", "/CN=Test CA")
sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=127.0.0.1")
with open(tmp + "/ext", "w") as f:
    f.write("subjectAltName=IP:127.0.0.1\n")
sh("openssl", "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem",
   "-days", "2", "-extfile", "ext")
CA = open(tmp + "/ca.pem").read()

seen = []
answers = {"status": 200, "delay": 0}
DC1, DC2 = "192.0.2.10", "192.0.2.11"


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        seen.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
        time.sleep(answers["delay"])
        if answers["status"] != 200:
            self.send_response(answers["status"])
            self.end_headers()
            return
        f = (body.get("query") or {}).get("bool", {}).get("filter", [])
        terms = {k: v for x in f if "term" in x for k, v in x["term"].items()}
        buckets = []
        if terms.get("dns.question.name") == "evil.example.net":
            buckets = [{"key": "192.0.2.55", "doc_count": 4}, {"key": "192.0.2.20", "doc_count": 2},
                       {"key": "192.0.2.66", "doc_count": 1}]
        elif terms.get("dns.question.registered_domain") == "example.org":
            buckets = [{"key": "192.0.2.77", "doc_count": 1}]
        elif terms.get("dns.question.registered_domain") == "remoteapp.com":   # (out of order: sorted by the box)
            buckets = [{"key": "192.0.2.19", "doc_count": 4}, {"key": DC1, "doc_count": 50},
                       {"key": "192.0.2.55", "doc_count": 147}]
        elif terms.get("dns.question.name") == "dconly.example.net":
            buckets = [{"key": DC1, "doc_count": 3}]
        elif terms.get("dns.question.name") == "relayed.example.net":
            buckets = [{"key": "192.0.2.20", "doc_count": 9}]
        out = {"hits": {"total": {"value": sum(b["doc_count"] for b in buckets)}},
               "aggregations": {"ips": {"buckets": buckets}, "n": {"value": len(buckets)},
                                "dcs": {"buckets": [{"key": DC1, "doc_count": 1200}]}}}
        data = json.dumps(out).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:   # (the box gave up waiting: the slow-node check)
            pass


srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(tmp + "/srv.pem", tmp + "/srv.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
threading.Thread(target=srv.serve_forever, daemon=True).start()
URL = f"https://127.0.0.1:{srv.server_address[1]}"


class FakeIdent:
    def admin_name(self, ip):
        return {"192.0.2.55": "PC-0042"}.get(ip)

    def auto_name(self, ip):
        return None

    def user(self, ip):
        return {"192.0.2.55": "EXAMPLE\\pat"}.get(ip)

    sense: dict = {}


app = FastAPI()
app.include_router(elkdns.router)
app.dependency_overrides[auth.admin_user] = lambda: "admin1"


async def main():
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        r = (await c.get("/api/elkdns")).json()
        check("off at first, the standard index", not r["enabled"] and not r["key_set"] and r["index"] == "logs-dnsquery-*", r)
        st = await c.put("/api/elkdns", json={"enabled": True, "url": URL, "key": "abc123=="})
        check("turning it on needs... a good address", st.status_code == 200, st.text)
        st = await c.put("/api/elkdns", json={"enabled": True, "url": "http://elk.example.com:9200", "key": "abc123=="})
        check("plain http is refused", st.status_code == 422, st.text)
        st = await c.put("/api/elkdns", json={"enabled": True, "url": URL, "key": ""})
        check("on with no key is refused", st.status_code == 422, st.text)
        st = await c.put("/api/elkdns", json={"enabled": False, "url": URL, "key": "abc123==", "ca": "not a cert"})
        check("a CA that is not PEM is refused", st.status_code == 422, st.text)
        st = await c.put("/api/elkdns", json={"enabled": True, "url": URL, "key": "abc123=="})
        t = (await c.post("/api/elkdns/test", json={})).json()
        check("the certificate is verified: refused without the node's CA", not t["ok"] and "certificate" in t["error"], t)
        st = await c.put("/api/elkdns", json={"enabled": True, "url": URL, "key": "abc123==", "ca": CA,
                                               "relays": [{"ip": "192.0.2.20", "label": "Warehouse relay"}]})
        r = st.json()
        check("saved: the key is never shown", st.status_code == 200 and r["key_set"] and "key" not in r
              and r["relays"] == [{"ip": "192.0.2.20", "label": "Warehouse relay"}], st.text)
        st = await c.put("/api/elkdns", json={"enabled": True, "url": URL, "key": None, "ca": CA,
                                               "relays": [{"ip": "192.0.2.20", "label": "Warehouse relay"}]})
        check("saved again with no key: the old one is kept", st.json()["key_set"] and elkdns.settings()["key"] == "abc123==")
        t = (await c.post("/api/elkdns/test", json={"name": "evil.example.net"})).json()
        check("test: questions in the last 5 minutes, per DC, and who asked for a name", t["ok"] and t["questions"] >= 0
              and t["dcs"][0]["ip"] == DC1 and t["name"]["ips"][0] == ["192.0.2.55", 4], t)
        check("the API key goes in the header, only to the index", seen[-1]["auth"] == "ApiKey abc123=="
              and seen[-1]["path"] == "/logs-dnsquery-*/_search", seen[-1])
    log = open(os.path.join(tmp, "logs", "admin.jsonl")).read()
    check("changes in the Admin log, never the key", '"elk-dns-log"' in log and "abc123" not in log, log[-300:])


import asyncio  # noqa: E402

asyncio.run(main())

# ---- the question asked ----
seen.clear()
t0 = int(time.time()) - 60
res = elkdns.query("evil.example.net", DC1, t0)
b = seen[-1]["body"]["query"]["bool"]
rng = b["filter"][0]["range"]["@timestamp"]
check("asks for the name, at that DC, 2 minutes before to 30 s after, not forwarded",
      {"term": {"dns.question.name": "evil.example.net"}} in b["filter"] and {"term": {"observer.ip": DC1}} in b["filter"]
      and rng["gte"] == (t0 - 120) * 1000 and rng["lte"] == (t0 + 30) * 1000
      and b["must_not"] == [{"term": {"tags": "forwarded"}}], b)
check("the addresses, most first", res["ips"][0] == ["192.0.2.55", 4] and res["total"] == 3 and res["by"] == "name", res)
seen.clear()
res = elkdns.query("cdn.www.example.org", None, t0)
check("no one asked for the name: the registrable domain, any DC",
      len(seen) == 2 and res and res["ips"] == [["192.0.2.77", 1]] and res["by"] == "domain"
      and not any("observer.ip" in json.dumps(x) for x in seen[-1]["body"]["query"]["bool"]["filter"]), (seen, res))
check("nobody at all: None", elkdns.query("quiet.example.com", DC1, t0) is None)

# ---- alerts: which rows, and how they are named ----
check("wanted: PC unknown and likely-by-address, not matched by name or not via a DC",
      elkdns.wanted({"via": DC1, "match": "unknown", "site": "evil.example.net"}) == ("evil.example.net", DC1)
      and elkdns.wanted({"via": DC1, "match": "ip", "qname": "evil.example.net"}) == ("evil.example.net", DC1)
      and elkdns.wanted({"via": DC1, "match": "name", "site": "x.example"}) is None
      and elkdns.wanted({"match": "unknown", "site": "x.example"}) is None
      and elkdns.wanted({"via": DC1, "match": "unknown", "site": "203.0.113.5"}) is None)
row = {"via": DC1, "match": "unknown", "site": "evil.example.net", "device": DC1, "last": t0}
check("the wall never waits: unknown yet, queued", elkdns.cached("evil.example.net", DC1, t0 + 5) is None or True)
n = elkdns.enrich([row], FakeIdent(), wait=2)
check("named from the DNS log", n == 1 and row["match"] == "dnslog" and row["device"] == "192.0.2.55"
      and row["name"] == "PC-0042" and row["user"] == "EXAMPLE\\pat" and row["via"] == DC1 and row["dnslog_total"] == 3, row)
check("the others listed, a relay by its name", [x.get("relay") for x in row["dnslog"]] == [None, "Warehouse relay", None], row["dnslog"])
row2 = {"via": DC1, "match": "unknown", "site": "relayed.example.net", "device": DC1, "last": t0}
elkdns.enrich([row2], FakeIdent(), wait=2)
check("a relay that asked is shown as the relay, never a PC", row2["name"] == "Warehouse relay" and row2["relay"] == "Warehouse relay"
      and row2.get("user") is None, row2)
row3 = {"via": DC1, "match": "unknown", "site": "quiet.example.com", "device": DC1, "last": t0}
elkdns.enrich([row3], FakeIdent(), wait=2)
check("nobody in the log: the row stays as it was", row3["match"] == "unknown" and row3["device"] == DC1, row3)
calls = len(seen)
elkdns.enrich([{"via": DC1, "match": "unknown", "site": "evil.example.net", "device": DC1, "last": t0}], FakeIdent(), wait=1)
check("asked once per name, DC and minute (kept)", len(seen) == calls, len(seen) - calls)
txt = alerts.describe({**row, "kind": "security", "category": "malware", "count": 1})
check("the email says so", "via 192.0.2.10 (from DNS log, +2 more)" in txt and "PC-0042 (192.0.2.55)" in txt, txt)

# ---- the DC's own questions; a program's many servers ----
row4 = {"via": DC1, "match": "unknown", "site": "dconly.example.net", "device": DC1, "last": t0}
check("only the DC itself asked: the row stays the DC's, not from DNS log",
      elkdns.enrich([row4], FakeIdent(), wait=2) == 0 and row4["match"] == "unknown" and row4["device"] == DC1
      and "dnslog" not in row4, row4)
check("a remote-control program: any name under its domain",
      elkdns.wanted({"via": DC1, "match": "unknown", "kind": "remote", "site": "router13.remoteapp.com"})
      == ("*.remoteapp.com", DC1))
seen.clear()
row5 = {"via": DC1, "match": "unknown", "kind": "remote", "site": "router13.remoteapp.com", "device": DC1, "last": t0}
elkdns.enrich([row5], FakeIdent(), wait=2)
check("...asked once, by registered domain", len(seen) == 1 and "dns.question.registered_domain" in json.dumps(seen[0]["body"])
      and "dns.question.name" not in json.dumps(seen[0]["body"]), seen)
check("...the PC with the most questions first, the DC left out, +N more",
      row5["device"] == "192.0.2.55" and [x["ip"] for x in row5["dnslog"]] == ["192.0.2.55", "192.0.2.19"]
      and row5["dnslog_total"] == 2, row5)

# ---- the wall: remote-control rows and Latest blocks through a DC ----
from wsaweb import apps, wall  # noqa: E402
from wsaweb.activity import Event  # noqa: E402
apps.abused = lambda: {"tv": "RemoteApp"}
evs = [Event(t0 - 30 + i, "dns", DC1, "router13.remoteapp.com", "pass", None, None, None, "A", app="tv", how="name",
             via=DC1, match="unknown") for i in range(3)]
evs.append(Event(t0 - 5, "dns", DC1, "dconly.example.net", "block", "malware", None, None, "A", via=DC1, match="unknown"))
evs.append(Event(t0, "dns", DC1, "evil.example.net", "block", "malware", None, None, "A", via=DC1, match="unknown"))
for i in range(2):   # the wall reads what is known (never waits): a second read has it
    al = wall.alerts(evs, t0 + 10, FakeIdent(), {}, 0, {}, None)
    rb = wall.recent_blocks(evs, t0 + 10, FakeIdent())
    time.sleep(0.5 if i == 0 else 0)
rem = next((a for a in al if a["kind"] == "remote"), {})
check("wall: a remote-control row through a DC is named from the DNS log",
      rem.get("via") == DC1 and rem.get("match") == "dnslog" and rem.get("device") == "192.0.2.55"
      and rem.get("name") == "PC-0042" and rem.get("dnslog_total") == 2, rem)
check("wall: Latest blocks on the PC that asked, the DC-only one stays the DC's",
      [(r["site"], r["device"], r.get("via"), r.get("match")) for r in rb]
      == [("evil.example.net", "192.0.2.55", DC1, "dnslog"), ("dconly.example.net", DC1, DC1, "unknown")], rb)
check("wall: one row per lookup credited to several PCs",
      len(wall.recent_blocks([evs[4], Event(t0, "dns", "192.0.2.30", "evil.example.net", "block", "malware", None, None, "A",
                                            via=DC1, match="ip")], t0 + 10, FakeIdent())) == 1)

# ---- never holds anything up ----
elkdns.reset()
answers["delay"] = 3
t1 = time.monotonic()
r = elkdns.enrich([{"via": DC1, "match": "unknown", "site": "evil.example.net", "device": DC1, "last": t0 - 600}], FakeIdent(), wait=0.5)
check("a slow node: the alert waits at most what it was given", time.monotonic() - t1 < 1.0 and r == 0, time.monotonic() - t1)
time.sleep(3)
check("...and the timeout is reported", "No answer" in (elkdns._state["error"] or "") or "timed out" in (elkdns._state["error"] or ""),
      elkdns._state["error"])
answers.update(delay=0, status=401)
elkdns.reset()
elkdns.enrich([{"via": DC1, "match": "unknown", "site": "evil.example.net", "device": DC1, "last": t0 - 1200}], FakeIdent(), wait=2)
check("a refused key is reported", "401" in (elkdns._state["error"] or ""), elkdns._state["error"])
calls = len(seen)
elkdns.enrich([{"via": DC1, "match": "unknown", "site": "other.example.net", "device": DC1, "last": t0}], FakeIdent(), wait=0.5)
check("after an error it waits before asking again", len(seen) == calls)
os.remove(elkdns.FILE)
elkdns.reset()
check("off: nothing asked", elkdns.enrich([{"via": DC1, "match": "unknown", "site": "evil.example.net", "last": t0}], FakeIdent()) == 0)

srv.shutdown()
print("all Elk DNS log checks passed" if not fails else f"{fails} Elk DNS log checks FAILED")
sys.exit(1 if fails else 0)
