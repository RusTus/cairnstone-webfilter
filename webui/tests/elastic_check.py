#!/usr/bin/env python3
"""For tests/test_elastic.sh: send the filter's events (made by the box's own siem.message from sample logs) to
Logstash, then check what Elasticsearch stored.
Usage: elastic_check.py send TMP   |   elastic_check.py verify TMP ELASTIC_PASSWORD OUT_DIR"""
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
mode, tmp = sys.argv[1], sys.argv[2]
os.environ.setdefault("WSA_STATE_DIR", os.path.join(tmp, "state"))
os.environ.setdefault("WSA_LOG_DIR", os.path.join(tmp, "logs"))
from wsaweb import siem  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


class Who:
    """Stand-in for who was signed in where (sample people and computers)."""
    PEOPLE = {"192.0.2.10": ("pat", "ACCT-PC-07"), "192.0.2.15": ("sam", "ENG-WS-03"), "192.0.2.21": ("alex", None),
              "192.0.2.44": ("kiosk", "KIOSK-LOBBY-1")}

    def __call__(self, ip, t):
        p = self.PEOPLE.get(ip)
        if not p:
            return {}
        return {"user": p[0], "domain": "EXAMPLE", **({"computer": p[1]} if p[1] else {})}


def events():
    """(kind, raw line) for every sample event: lookups and connections from the sample logs, plus intrusion
    alerts and admin log lines."""
    logs = os.path.join(tmp, "logs")
    subprocess.run([sys.executable, os.path.join(HERE, "sample_logs.py"), logs, "1"], check=True, stdout=subprocess.DEVNULL)
    out = []
    for kind in ("dns", "flows"):
        with open(os.path.join(logs, kind + ".jsonl")) as f:
            out += [(kind, ln) for ln in f if ln.strip()]
    now = time.time()
    rules = [(2024217, "ET SCAN Possible Nmap User-Agent Observed", "Web Application Attack", 1, "198.51.100.23"),
             (2010935, "ET SCAN Suspicious inbound to MSSQL port 1433", "Potentially Bad Traffic", 2, "203.0.113.77"),
             (2001219, "ET SCAN Potential SSH Scan", "Attempted Information Leak", 2, "198.51.100.23")]
    for i in range(30):
        sid, name, cat, sev, src = rules[i % 3]
        ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now - i * 2400)) + ".000000+0000"
        out.append(("ids", json.dumps({"timestamp": ts, "event_type": "alert", "src_ip": src, "src_port": 40000 + i,
                                       "dest_ip": "192.0.2.80", "dest_port": [443, 1433, 22][i % 3], "proto": "TCP",
                                       "alert": {"signature": name, "signature_id": sid, "category": cat,
                                                 "severity": sev, "action": "allowed"}})))
    admin = [{"action": "sign-in", "ok": False}, {"action": "sign-in", "ok": True},
             {"action": "category-correction", "site": "news.example", "category": "(none)"},
             {"action": "policy", "group": "Guests"}, {"action": "siem", "enabled": True, "format": "ecs"}]
    for i, a in enumerate(admin):
        out.append(("admin", json.dumps({"t": now - i * 3000, "user": "admin", "ip": "192.0.2.2", **a})))
    return out


def send():
    who = Who()
    d = {**siem._defaults(), "dns": "all", "flows": "all"}
    ecs = [m for m in (siem.message(k, ln, {**d, "format": "ecs"}, "filter-test", who) for k, ln in events()) if m]
    tcp, udp = ecs[:-20], ecs[-20:]
    with socket.create_connection(("127.0.0.1", 5514), timeout=10) as s:
        s.sendall(b"".join(m + b"\n" for m in tcp))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for m in udp:
        u.sendto(m, ("127.0.0.1", 5514))
    gelf = [m for m in (siem.message(k, ln, {**d, "dns": "blocked", "flows": "blocked", "format": "gelf"}, "filter-test", who)
                        for k, ln in events()) if m]
    for m in gelf:
        u.sendto(m, ("127.0.0.1", 12201))
    with open(os.path.join(tmp, "sent.json"), "w") as f:
        json.dump({"ecs": len(ecs), "gelf": len(gelf)}, f)
    print(f"sent {len(ecs)} ECS events ({len(udp)} over UDP) and {len(gelf)} GELF messages")


def verify(pw, out):
    ctx = ssl.create_default_context(cafile=os.path.join(tmp, "ca.crt"))
    import base64
    auth = "Basic " + base64.b64encode(f"elastic:{pw}".encode()).decode()

    def es(path, body=None):
        req = urllib.request.Request("https://localhost:9200" + path, data=json.dumps(body).encode() if body else None,
                                     headers={"Authorization": auth, "Content-Type": "application/json"},
                                     method="POST" if body else "GET")
        with urllib.request.urlopen(req, context=ctx) as r:
            return json.load(r)
    sent = json.load(open(os.path.join(tmp, "sent.json")))
    idx = "logs-cynthology_webfilter-default"
    n = 0
    for _ in range(30):
        try:
            n = es(f"/{idx}/_count")["count"]
        except Exception:
            n = 0
        if n >= sent["ecs"]:
            break
        time.sleep(2)
        es(f"/{idx}/_refresh", {}) if n else None
    check(f"every ECS event stored ({n} of {sent['ecs']}), TCP and UDP", n == sent["ecs"], n)
    r = es(f"/{idx}/_search", {"size": 0, "aggs": {"d": {"terms": {"field": "event.dataset"}}}})
    by = {b["key"]: b["doc_count"] for b in r["aggregations"]["d"]["buckets"]}
    check("lookups, connections, intrusion alerts and admin log", all(by.get("cynthology_webfilter." + k) for k in
                                                                     ("dns", "flows", "ids", "admin")), by)
    want = {"@timestamp": "date", "source.ip": "ip", "destination.ip": "ip", "destination.port": "long",
            "dns.question.name": "keyword", "dns.resolved_ip": "ip", "user.name": "keyword", "event.duration": "long",
            "network.bytes": "long", "rule.category": "keyword", "rule.name": "keyword", "event.type": "keyword",
            "related.ip": "ip", "source.domain": "keyword", "url.domain": "keyword", "event.dataset": "keyword"}
    caps = es(f"/{idx}/_field_caps?fields=" + ",".join(want))["fields"]
    got = {f: sorted(caps.get(f, {})) for f in want}
    check("ECS fields get Elasticsearch's right types (addresses, ports, times)",
          all(got[f] == [t] or (t == "keyword" and got[f] in (["constant_keyword"], ["keyword"])) for f, t in want.items()), got)
    ign = es(f"/{idx}/_count", {"query": {"exists": {"field": "_ignored"}}})["count"]
    check("no field refused by the mapping", ign == 0, ign)
    sample = es(f"/{idx}/_search", {"size": 4, "query": {"bool": {"must": [{"term": {"event.type": "denied"}}]}}})
    doc = sample["hits"]["hits"][0]["_source"] if sample["hits"]["hits"] else {}
    check("a blocked lookup: who, which device, which category", doc.get("event", {}).get("kind") == "event"
          and doc.get("rule", {}).get("category") and doc.get("observer", {}).get("product") == "Web Filter", doc)
    check("no Logstash bookkeeping fields", "@version" not in doc and "original" not in doc.get("event", {}), list(doc))
    with open(os.path.join(out, "sample-events.json"), "w") as f:
        json.dump([h["_source"] for h in sample["hits"]["hits"]], f, indent=1)
    gn = 0
    for _ in range(15):
        try:
            gn = es("/gelf-check/_count")["count"]
        except Exception:
            gn = 0
        if gn >= sent["gelf"]:
            break
        time.sleep(2)
    check(f"GELF: every message read by a GELF input ({gn} of {sent['gelf']})", gn == sent["gelf"], gn)
    g = es("/gelf-check/_search", {"size": 1, "query": {"bool": {"filter": [{"term": {"source.keyword": "dns"}}, {"exists": {"field": "user"}}]}}})["hits"]["hits"]
    g = g[0]["_source"] if g else {}
    check("GELF: the fields arrive by name", g.get("name") and g.get("action") == "block" and g.get("user") and g.get("message"), g)


if mode == "send":
    send()
else:
    verify(sys.argv[3], sys.argv[4])
    sys.exit(1 if fails else 0)
