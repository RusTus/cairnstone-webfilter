#!/usr/bin/env python3
"""Rejected inspection certificate: what counts (certreject.count)."""
import os
import sys
import tempfile
import time

os.environ["WSA_STATE_DIR"] = tempfile.mkdtemp()
os.environ["WSA_DEV"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wsaweb.activity import Event  # noqa: E402
from wsaweb import certreject  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


now = int(time.time())


def ev(ip, site, how, why, t=None, action="untrusted"):
    return Event(t or now - 60, "conn", ip, site, action, None, "Everyone", None, why, how=how)


c = certreject.count([
    ev("192.0.2.1", "a.example", "certain", "sent unknown_ca after our certificate", now - 2 * 86400),   # over a day old
    ev("192.0.2.1", "b.example", "likely", "hung up after our certificate"),
    ev("192.0.2.1", "b.example", "certain", "sent certificate_unknown after our certificate"),          # makes it sure
    ev("192.0.2.1", "b.example", "likely", "hung up after our certificate"),
    ev("192.0.2.2", "c.example", "likely", "hung up after our certificate"),
    ev("192.0.2.2", "c.example", "likely", "reset the connection after our certificate"),
    ev("192.0.2.3", "d.example", None, "connection timed out"),                                         # an older filter's
    ev("192.0.2.3", "e.example", "certain", "x", action="pass"),                                        # not a rejection
], now)
check("over a day old: not counted", "a.example" not in c["sites"], c["sites"])
b = c["devices"].get("192.0.2.1", {}).get("sites", {}).get("b.example", {})
check("an alert makes the hang-ups on the same site sure too, with the alert as the evidence", b.get("sure")
      and b.get("count") == 3 and b.get("evidence") == "sent certificate_unknown after our certificate", b)
check("two hang-ups alone are not counted", "c.example" not in c["sites"], c["sites"])
check("lines without certainty, and other actions, are not counted", "d.example" not in c["sites"] and "e.example" not in c["sites"])
many = certreject.count([ev("192.0.2.9", f"s{i}.example", "certain", "sent unknown_ca after our certificate") for i in range(3)], now)
check("sure rejections on 3 sites: the device may not have the CA", many["devices"]["192.0.2.9"]["many"])
sys.exit(1 if fails else 0)
