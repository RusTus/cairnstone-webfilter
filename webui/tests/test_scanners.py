#!/usr/bin/env python3
"""Trusted vulnerability scanners: weekly windows, who opened the connection, what is quieted."""
import ipaddress
import os
import sys
import tempfile
import time

os.environ["WSA_STATE_DIR"] = tempfile.mkdtemp()
os.environ["WSA_DEV"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wsaweb import scanners  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def at(wday, hh, mm):
    """A local time on that weekday (0 Monday) of some week."""
    base = time.mktime((2026, 12, 14, hh, mm, 0, 0, 0, -1))   # Monday 14 December 2026
    return base + wday * 86400


wk = {"windows": [{"from_day": 5, "from_time": "20:00", "to_day": 0, "to_time": "05:00"}]}
check("no window: always", scanners.in_window({}, at(2, 12, 0)))
check("over the weekend: Saturday night", scanners.in_window(wk, at(5, 21, 0)))
check("...Sunday", scanners.in_window(wk, at(6, 12, 0)))
check("...early Monday (over the end of the week)", scanners.in_window(wk, at(0, 4, 59)))
check("...not Monday 05:00", not scanners.in_window(wk, at(0, 5, 0)))
check("...not Saturday afternoon", not scanners.in_window(wk, at(5, 19, 59)))
check("...not midweek", not scanners.in_window(wk, at(2, 12, 0)))
night = {"windows": [{"from_day": 1, "from_time": "22:00", "to_day": 2, "to_time": "02:00"}, {"from_day": 3, "from_time": "01:00", "to_day": 3, "to_time": "03:00"}]}
check("several windows", scanners.in_window(night, at(1, 23, 0)) and scanners.in_window(night, at(3, 2, 0))
      and not scanners.in_window(night, at(3, 4, 0)))
check("window text", scanners.window_text(wk) == "Sat 20:00–Mon 05:00" and scanners.window_text({}) == "always")

check("originator: the flow's when given", scanners.originator({"src": "b", "dst": "a", "flow_src": "a", "flow_dst": "b"}) == ("a", "b"))
check("originator: a reply came from the other side", scanners.originator({"src": "b", "dst": "a", "direction": "to_client"}) == ("a", "b"))
check("originator: else the packet's source", scanners.originator({"src": "a", "dst": "b"}) == ("a", "b"))

nets = [ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("198.51.100.0/24")]
x = {"ip": "192.0.2.66", "windows": []}
scan = {"192.0.2.66": x}
t = time.time()
check("quiet: scanner to inside", scanners.quiet({"src": "192.0.2.66", "dst": "198.51.100.7", "t": t}, nets, scan) is x)
check("quiet: the inside device's reply", scanners.quiet({"src": "192.0.2.9", "dst": "192.0.2.66", "direction": "to_client", "t": t}, nets, scan) is x)
check("not quiet: scanner to the internet", scanners.quiet({"src": "192.0.2.66", "dst": "203.0.113.5", "t": t}, nets, scan) is None)
check("not quiet: the internet's reply to it", scanners.quiet({"src": "203.0.113.5", "dst": "192.0.2.66", "direction": "to_client", "t": t}, nets, scan) is None)
check("not quiet: another device starting a connection to it", scanners.quiet({"src": "192.0.2.9", "dst": "192.0.2.66", "t": t}, nets, scan) is None)
check("not quiet: no scanners", scanners.quiet({"src": "192.0.2.66", "dst": "192.0.2.9", "t": t}, nets, {}) is None)
check("not quiet: outside its window", scanners.quiet({"src": "192.0.2.66", "dst": "192.0.2.9", "t": at(2, 12, 0)}, nets,
                                                       {"192.0.2.66": wk}) is None)


class FakeIdent:
    mac_of = {"192.0.2.70": "aa:bb:cc:00:00:70", "192.0.2.71": "aa:bb:cc:00:00:70"}


scanners._save([{"mac": "aa:bb:cc:00:00:70", "ip": None, "name": "scanner", "windows": []},
                {"mac": None, "ip": "192.0.2.80", "name": "", "windows": []}])
a = scanners.addresses(FakeIdent())
check("by network card: every address it has now; else the fixed address", set(a) == {"192.0.2.70", "192.0.2.71", "192.0.2.80"}, a)
s = scanners.summary(a, {id(a["192.0.2.70"]): 4})
check("summary: one line per scanner", [(r["name"], sorted(r["ips"]), r["quieted"]) for r in s] ==
      [("scanner", ["192.0.2.70", "192.0.2.71"], 4), ("192.0.2.80", ["192.0.2.80"], 0)], s)
sys.exit(1 if fails else 0)
