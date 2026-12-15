#!/usr/bin/env python3
"""Which policy group a device gets by who it is: AD groups and device names, within the group's networks."""
import os
import sys
import tempfile
import time

tmp = tempfile.mkdtemp()
os.environ["WSA_FILTER"] = os.path.join(tmp, "filter.toml")
os.environ["WSA_STATE_DIR"] = os.path.join(tmp, "state")
os.environ["WSA_DEV"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wsaweb import users  # noqa: E402

with open(os.environ["WSA_FILTER"], "w") as f:
    f.write('''
[[group]]
name = "Everyone"
subnets = ["0.0.0.0/0", "::/0"]
[[group]]
name = "Kiosks"
subnets = ["0.0.0.0/0", "::/0"]
device_names = ["KIOSK-*", "lobby-screen-?"]
[[group]]
name = "Engineers"
subnets = []
ad_groups = ["Mechanical Engineers"]
[[group]]
name = "Plant floor staff"
subnets = ["10.2.0.0/16"]
ad_groups = ["Staff"]
[[group]]
name = "Printers"
subnets = ["172.16.1.0/24"]
''')
fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


now = int(time.time())
binds = {"10.1.0.5": {"t": now, "groups": ["mechanical engineers", "Staff"]},
         "10.2.0.9": {"t": now, "groups": ["Staff"]},
         "10.1.0.9": {"t": now, "groups": ["Staff"]},
         "10.1.0.7": {"t": now, "groups": ["KIOSK users"]},
         "10.1.0.8": {"t": now - 13 * 3600, "groups": ["Mechanical Engineers"]}}
names = {"10.1.0.7": {"kiosk-04"}, "10.3.0.2": {"lobby-screen-1"}, "10.3.0.3": {"lobby-screen-12"},
         "172.16.1.20": {"hp-laserjet"}, "10.1.0.5": {"eng-ws-3"}}
a = users.assignments(binds, now, names=names)
check("device name pattern, any case: kiosk", a.get("10.1.0.7") == "Kiosks", a)
check("? is one character", a.get("10.3.0.2") == "Kiosks" and "10.3.0.3" not in a, a)
check("AD group, any case, anywhere", a.get("10.1.0.5") == "Engineers", a)
check("first group in order wins (kiosk name beats nothing; engineer before staff)", a.get("10.1.0.5") == "Engineers")
check("AD group limited to its networks: inside", a.get("10.2.0.9") == "Plant floor staff", a)
check("...outside: not assigned (addresses decide)", "10.1.0.9" not in a, a)
check("a sign-in that is no longer current does not count", "10.1.0.8" not in a, a)
check("groups by address are not in the file (the filter matches those itself)", "172.16.1.20" not in a, a)

# security audit: a name the device gives itself (DHCP, mDNS, NetBIOS) must not choose its policy group
class FakeIdent:
    mac_of = {"10.9.0.1": "aa:bb:cc:00:00:01", "10.9.0.2": "aa:bb:cc:00:00:02"}
    sense = {"aa:bb:cc:00:00:01": {"names": {"KIOSK-99": 1}}}

    def name_maps(self):
        return {"10.9.0.3": "Kiosk-03"}, {"10.9.0.1": "KIOSK-99"}


now = int(time.time())
users._load()["computers"].update({
    "10.9.0.2": {"name": "KIOSK-07", "t": now - 600, "mac": "aa:bb:cc:00:00:02"},
    "10.9.0.3": {"name": "KIOSK-08", "t": now - 600},                           # an admin named it Kiosk-03
    "10.9.0.4": {"name": "KIOSK-09", "t": now - 7 * 86400},                     # signed in a week ago
    "10.9.0.5": {"name": "KIOSK-10", "t": now - 600, "mac": "aa:bb:cc:00:00:99"},   # another card there now
    "10.9.0.6": {"name": "KIOSK-11", "t": now - 600},                           # noted before cards were: a newer device
    "10.9.0.7": {"name": "KIOSK-12", "t": now - 600},                           # ...the same device
})
FakeIdent.mac_of.update({"10.9.0.5": "aa:bb:cc:00:00:05", "10.9.0.6": "aa:bb:cc:00:00:06", "10.9.0.7": "aa:bb:cc:00:00:07"})
FakeIdent.sense.update({"aa:bb:cc:00:00:06": {"first": now - 60}, "aa:bb:cc:00:00:07": {"first": now - 30 * 86400}})
dn = users.device_names(FakeIdent())
check("self-announced names are not used for groups", "10.9.0.1" not in dn, dn)
check("the computer's name in the domain is", dn.get("10.9.0.2") == {"kiosk-07"}, dn)
check("a name given by an admin is, and only that (the domain's name is not)", dn.get("10.9.0.3") == {"kiosk-03"}, dn)
check("a domain name from a sign-in over a day old is not", "10.9.0.4" not in dn, dn)
check("...nor one signed in from another network card than the one there now", "10.9.0.5" not in dn, dn)
check("...nor, without a card noted, when the device there was first heard after the sign-in", "10.9.0.6" not in dn
      and dn.get("10.9.0.7") == {"kiosk-12"}, dn)
check("the reasons, for the device page", [users.domain_name_use(ip, users._load()["computers"][ip], FakeIdent(),
                                                                  {"10.9.0.3": 1}, now) for ip in ("10.9.0.2", "10.9.0.3", "10.9.0.4", "10.9.0.5")]
      == ["yes", "saved", "old", "other"])
from wsaweb import devices  # noqa: E402
_sd = devices.sense_devices
devices.sense_devices = lambda: {"aa:bb:cc:00:00:01": {"ips": {"10.9.0.1": now - 900, "10.9.0.8": now - 5}},
                                 "aa:bb:cc:00:00:08": {"ips": {"10.9.0.8": now - 300}}}
check("the network card noted at a sign-in: the one heard at the address last", users._macs_now() ==
      {"10.9.0.1": "aa:bb:cc:00:00:01", "10.9.0.8": "aa:bb:cc:00:00:01"}, users._macs_now())
devices.sense_devices = _sd

print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
