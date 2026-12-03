#!/usr/bin/env python3
"""Alerts: what gets sent when (wsaweb.alerts.check with made-up wall feeds; sending is captured)."""
import json
import os
import sys
import tempfile

tmp = tempfile.mkdtemp()
os.environ.update({"WSA_ALERTS_CONF": tmp + "/alerts.json", "WSA_STATE_DIR": tmp + "/state", "WSA_LOG_DIR": tmp,
                   "WSA_ALERTS_EVERY": "0"})
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wsaweb import alerts  # noqa: E402

fails = 0
sent = []
fail_next = [False]


def fake_send(d, subject, body, items):
    if fail_next[0]:
        fail_next[0] = False
        return ["webhook: down"]
    sent.append((subject, body))
    return []


alerts._send = fake_send


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def feed(*al):
    return {"alerts": list(al)}


MAL = {"id": "security|192.0.2.5|bad.example", "kind": "security", "level": "critical", "device": "192.0.2.5",
       "name": "Front desk", "site": "bad.example", "category": "malware", "count": 3}
VPN = {"id": "bypass|192.0.2.6|vpn.example", "kind": "bypass", "level": "warning", "device": "192.0.2.6",
       "site": "vpn.example", "category": "vpn", "count": 1}
SVC = {"id": "svc|wsa-dns", "kind": "service", "level": "critical", "service": "Filter", "state": "failed", "box": True}
OLD = {"id": "security|192.0.2.9|old.example", "kind": "security", "level": "critical", "device": "192.0.2.9",
       "site": "old.example", "category": "phishing", "count": 1}

check("off: nothing sent", alerts.check(1000, feed(MAL)) == {"sent": 0} and not sent)
with open(tmp + "/alerts.json", "w") as f:
    json.dump({"level": "critical", "webhook": {"enabled": True, "url": "https://hooks.example/x", "format": "json"}}, f)
r = alerts.check(1000, feed(OLD))
check("turned on: alerts already showing are not sent", r.get("baseline") == 1 and not sent, r)
alerts.check(1060, feed(OLD, MAL, VPN))
check("a new alert is sent", len(sent) == 1 and "Malware blocked: Front desk (192.0.2.5) → bad.example (3×)" in sent[0][1],
      sent)
check("...only at or above the chosen level", "vpn.example" not in sent[0][1])
check("...with the box in the subject", sent[0][0].startswith("[Web filter ") and "1 new alert" in sent[0][0])
alerts.check(1120, feed(OLD, MAL, VPN))
check("not sent twice", len(sent) == 1)
alerts.check(1180, feed(OLD, MAL, SVC))
check("a box problem is sent", len(sent) == 2 and "Filter is not running (failed)" in sent[1][1], sent[-1])
alerts.check(1240, feed(OLD, MAL))
check("...and when it is fixed", len(sent) == 3 and sent[2][1].startswith("Resolved: Filter"), sent[-1])
alerts.check(1300, feed(OLD))
alerts.check(1360, feed(OLD, MAL))
check("an alert that went away and came back is sent again", len(sent) == 4 and "bad.example" in sent[3][1])
fail_next[0] = True
new1 = {**MAL, "id": "security|192.0.2.7|x.example", "site": "x.example"}
alerts.check(1420, feed(OLD, MAL, new1))
check("not sent when sending fails", len(sent) == 4)
alerts.check(1480, feed(OLD, MAL, new1))
check("...tried again next round", len(sent) == 5 and "x.example" in sent[4][1])
# the hourly limit
n0 = len(sent)
for i in range(20):
    a = {**MAL, "id": f"security|192.0.2.{100 + i}|y.example", "device": f"192.0.2.{100 + i}", "name": None}
    alerts.check(2000 + i * 60, feed(a))
check("at most 12 messages an hour", 0 < len(sent) - n0 <= 12, len(sent) - n0)
later = {**MAL, "id": "security|192.0.2.250|z.example", "site": "z.example"}
alerts.check(2000 + 3600 + 600, feed(later))
check("the next one says how many were not sent", "not sent: the hourly limit" in sent[-1][1], sent[-1])
with open(tmp + "/alerts.json", "w") as f:
    json.dump({"level": "warning", "webhook": {"enabled": True, "url": "https://hooks.example/x", "format": "json"}}, f)
alerts.check(9000, feed(VPN, later))
check("a lower level includes warnings", "VPN blocked" in sent[-1][1], sent[-1])
ids = {"id": "ids|192.0.2.5|1", "kind": "ids", "level": "critical", "device": "192.0.2.5", "signature": "ET TEST",
       "other": "203.0.113.4", "count": 2}
check("intrusion alerts read well", alerts.describe(ids) == "Intrusion alert: ET TEST (192.0.2.5 ↔ 203.0.113.4) (2×)")
check("fail-open reads well", alerts.describe({"kind": "unfiltered", "reason": "watchdog"}).startswith("Traffic is passing unfiltered"))
sys.exit(1 if fails else 0)
