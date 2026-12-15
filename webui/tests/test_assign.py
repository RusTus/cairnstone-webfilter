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

# the group follows the device (its network card, or its VPN tunnel), never the address
from wsaweb import vpnusers  # noqa: E402
A, B, M = "aa:bb:cc:00:01:0a", "aa:bb:cc:00:01:0b", "aa:bb:cc:00:01:0c"
V, V2, V3, V4 = "198.51.100.10", "198.51.100.11", "198.51.100.12", "198.51.100.13"   # VPN tunnel addresses


class Ident2:
    mac_of = {"192.0.2.10": B,      # was A at the sign-ins: an address reused by a new device (a phone)
              "192.0.2.21": M}      # M signed in at 192.0.2.20, then got a new address
    sense = {B: {"first": now - 86400}, M: {"first": now - 30 * 86400}}

    def name_maps(self):
        return {}, {}


_ident, _idx, _isv = devices.Ident, vpnusers._index, vpnusers.is_vpn
devices.Ident = Ident2
vpnusers._index = lambda: {V: [[now - 7200, None, "alice"]],                 # alice's tunnel, still up
                           V2: [[now - 7200, now - 3600, "alice"], [now - 600, None, "bob"]],   # now bob's
                           V3: [[now - 7200, now - 3000, "alice"]]}          # ended
vpnusers.is_vpn = lambda ip: ip.startswith("198.51.100.")
users._load()["computers"].update({
    "192.0.2.10": {"name": "WS-20", "t": now - 600, "mac": A},
    "192.0.2.20": {"name": "WS-21", "t": now - 900, "mac": M},
    V: {"name": "WS-30", "t": now - 3600},
    V3: {"name": "WS-31", "t": now - 6000},
    V4: {"name": "WS-32", "t": now - 600},            # no tunnel events for this address: the time rules
})
binds2 = {"192.0.2.10": {"user": "pat", "t": now - 600, "groups": ["Mechanical Engineers"], "mac": A},
          "192.0.2.20": {"user": "sam", "t": now - 900, "groups": ["Mechanical Engineers"], "mac": M},
          V: {"user": "alice", "t": now - 3600, "groups": ["Mechanical Engineers"]},
          V2: {"user": "alice", "t": now - 5000, "groups": ["Mechanical Engineers"]},
          V3: {"user": "alice", "t": now - 6000, "groups": ["Mechanical Engineers"]}}
users._load()["bindings"].update(binds2)
dn = users.device_names(Ident2(), now)
a = users.assignments(binds2, now)
check("an address reused by a new network card: the old device's name in the domain is dropped at once",
      "192.0.2.10" not in dn, dn)
check("...and the person who signed in there, and the group, at once", "192.0.2.10" not in a, a)
check("the same network card at a new address keeps its name in the domain straight away",
      dn.get("192.0.2.21") == {"ws-21"}, dn)
check("...and its signed-in person and group", a.get("192.0.2.21") == "Engineers", a)
check("...and the old address keeps it too while the card is last heard there", a.get("192.0.2.20") == "Engineers", a)
check("a VPN address: the name and person signed in during the tunnel there now count", dn.get(V) == {"ws-30"}
      and a.get(V) == "Engineers", (dn.get(V), a.get(V)))
check("a VPN address reused by another person: the earlier person is dropped", V2 not in a, a)
check("a VPN tunnel that has ended: name and person dropped", V3 not in dn and V3 not in a, (dn.get(V3), a.get(V3)))
check("a VPN address without tunnel events: the time rules", dn.get(V4) == {"ws-32"}, dn)
w = users.why_assigned("192.0.2.21", now)
check("where the group comes from, for the device page", w["chosen"] == "Engineers" and w["source"]["pc"] == "WS-21"
      and w["source"]["pc_how"] == "moved" and w["source"]["user"] == "sam" and w["source"]["user_how"] == "moved", w["source"])
w = users.why_assigned("192.0.2.10", now)
check("...and why the old device's is not used", w["chosen"] is None and w["source"]["pc_how"] == "other"
      and w["source"]["user_how"] == "other", w["source"])
devices.Ident, vpnusers._index, vpnusers.is_vpn = _ident, _idx, _isv

print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
