#!/usr/bin/env python3
"""Clues from a device's lookups (devices.py): a DNS server's lookups are made for the devices that use it, so a domain
controller, or any device relaying many lookups, gets none. In-process. Usage: test_clues.py"""
import os
import sys
import tempfile

tmp = tempfile.mkdtemp()
os.environ.update(WSA_STATE_DIR=tmp, WSA_LOG_DIR=tmp, WSA_DEV="1")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wsaweb import devices, users  # noqa: E402
from wsaweb.activity import Event  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def ev(ip, kind, site, t=1000):
    return Event(t, kind, ip, site, "pass", None, None, None, None)


laptop = [ev("10.0.0.5", "dns", "www.msftconnecttest.com"), ev("10.0.0.5", "dns", "mesu.apple.com")] + \
    [ev("10.0.0.5", "conn", "example.com")] * 5
r = devices._clues("10.0.0.5", laptop, 2)
check("a computer: clues from its own lookups", {c["what"] for c in r["clues"]} == {"Windows", "Apple (iPhone, iPad or Mac)"}
      and r["dns_for_others"] is None, r)

dc_ev = [ev("10.0.0.10", "dns", "config.prod.mobile.roku.com"), ev("10.0.0.10", "dns", "play.googleapis.com")]
real = users._dc_addrs
users._dc_addrs = lambda d: {"10.0.0.10": "DC01"}
r = devices._clues("10.0.0.10", dc_ev, 2)
check("a domain controller: none, it looks names up for others", r == {"clues": [], "dns_for_others": "dc"}, r)
users._dc_addrs = real

relay = [ev("10.0.0.11", "dns", "play.googleapis.com")] * 400 + [ev("10.0.0.11", "conn", "x.example")] * 5
r = devices._clues("10.0.0.11", relay, 400)
check("another DNS server (many lookups, few connections of its own): none", r == {"clues": [], "dns_for_others": "relay"}, r)
busy = [ev("10.0.0.12", "dns", "play.googleapis.com")] * 400 + [ev("10.0.0.12", "conn", "x.example")] * 50
r = devices._clues("10.0.0.12", busy, 400)
check("...a busy computer with its own connections keeps its clues", r["dns_for_others"] is None and r["clues"], r)

print("clue checks: " + ("all passed" if not fails else f"{fails} FAILED"))
sys.exit(1 if fails else 0)
