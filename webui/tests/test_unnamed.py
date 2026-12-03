#!/usr/bin/env python3
"""Why a device is unnamed: the gateway from the routing table, the box's own ports, the other hints."""
import os
import sys
import tempfile

tmp = tempfile.mkdtemp()
with open(f"{tmp}/route", "w") as f:
    f.write("Iface\tDestination\tGateway\tFlags\nbr0\t00000000\t0289A8C0\t0003\nbr0\t0089A8C0\t00000000\t0001\n")
os.makedirs(f"{tmp}/net/eno1")
with open(f"{tmp}/net/eno1/address", "w") as f:
    f.write("00:0C:29:00:00:01\n")
os.environ.update(WSA_PROC_ROUTE=f"{tmp}/route", WSA_SYS_NET=f"{tmp}/net", WSA_STATE_DIR=tmp)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wsaweb import devices  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


gw, mine = devices.gateways(), devices.own_macs()
check("default gateway read from the routing table", gw == {"192.168.137.2"}, gw)
check("own port addresses", mine == {"00:0c:29:00:00:01"}, mine)
w = lambda d, rec={}, ident=False: devices.unnamed_why(d, rec, gw, mine, ident)  # noqa: E731
check("the gateway, quiet, not asked", w({"ip": "192.168.137.2", "mac": "00:50:56:e4:58:ce", "lookups": 0})
      == ["gateway", "quiet", "identify_off"])
check("the box itself first", w({"ip": "192.168.137.133", "mac": "00:0C:29:00:00:01", "lookups": 0})[0] == "this_box")
check("private address", w({"ip": "192.168.137.50", "mac": "02:11:22:33:44:55", "lookups": 9}, {"private_mac": True}, True)
      == ["private"])
check("known only by address", w({"ip": "192.168.137.51", "mac": None, "lookups": 3}, {}, True) == ["no_mac"])
check("nothing else known", w({"ip": "192.168.137.52", "mac": "00:11:22:33:44:55", "lookups": 3}, {}, True) == ["silent"])
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
