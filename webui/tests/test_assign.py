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
A, B, M = "00:00:5e:00:53:0a", "00:00:5e:00:53:0b", "00:00:5e:00:53:0c"   # (global: a private MAC is never carried)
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

# the agent on the PC (agentident): its word comes first while it is fresh, and follows the network card
from wsaweb import agentident  # noqa: E402
C, D, P, S = "00:00:5e:00:53:40", "00:00:5e:00:53:50", "00:00:5e:00:53:99", "00:00:5e:00:53:60"
V5 = "198.51.100.14"
Ident2.mac_of.update({"192.0.2.40": C, "192.0.2.41": C, "192.0.2.50": P, "192.0.2.51": D, "192.0.2.60": S,
                      "192.0.2.61": "00:00:5e:00:53:61", "192.0.2.62": "00:00:5e:00:53:62"})
vpnusers._index = lambda: {V5: [[now - 1200, None, "pat"]], V2: [[now - 7200, now - 3600, "alice"], [now - 600, None, "bob"]]}
agentident._GROUPS["pat"] = (time.time(), ["Mechanical Engineers"])


def hello(ip, comp, macs, us, t):
    return {"t": t, "ip": ip, "computer": comp, "macs": macs, "ips": [ip], "users": us}


agentident._STATE = {
    "a" * 32: hello("192.0.2.41", "WS-40", [C], ["EXAMPLE\\pat"], now - 30),      # was at .40, a new DHCP address
    "b" * 32: hello(V5, "WS-45", [], ["EXAMPLE\\pat"], now - 60),                  # on the VPN, tunnel up since before
    "c" * 32: hello(V2, "WS-46", [], ["EXAMPLE\\pat"], now - 620),                 # said hello before bob's tunnel began
    "d" * 32: hello("192.0.2.50", "WS-50", [D], ["EXAMPLE\\pat"], now - 120),      # agent stopped; a phone has the address
    "e" * 32: hello("192.0.2.51", "WS-51", [D], ["EXAMPLE\\pat"], now - 900),      # not heard for 15 minutes
    "f" * 32: hello("192.0.2.60", "WS-60", [S], ["EXAMPLE\\pat"], now - 60),       # the domain says another PC and person
    "g" * 32: hello("192.0.2.61", "WS-61", [], [], now - 60),                       # nobody signed in
    "h" * 32: hello("192.0.2.62", "WS-62", [], ["EXAMPLE\\pat", "EXAMPLE\\sam"], now - 60),   # a shared PC
}
agentident._BY_IP = None
users._load()["computers"].update({"192.0.2.60": {"name": "WS-OLD", "t": now - 600, "mac": S},
                                   "192.0.2.51": {"name": "WS-OLD51", "t": now - 600, "mac": D}})
binds3 = {"192.0.2.60": {"user": "bob", "t": now - 600, "groups": [], "mac": S},
          "192.0.2.61": {"user": "pat", "t": now - 600, "groups": ["Mechanical Engineers"], "mac": "00:00:5e:00:53:61"},
          "192.0.2.62": {"user": "sam", "t": now - 600, "groups": ["Mechanical Engineers"], "mac": "00:00:5e:00:53:62"},
          "192.0.2.51": {"user": "sam", "t": now - 600, "groups": ["Mechanical Engineers"], "mac": D}}
users._load()["bindings"].update(binds3)
dn = users.device_names(Ident2(), now)
a = users.assignments({**binds2, **binds3}, now)
check("agent PC changes address: its name and person follow at once", dn.get("192.0.2.41") == {"ws-40"}
      and a.get("192.0.2.41") == "Engineers", (dn.get("192.0.2.41"), a.get("192.0.2.41")))
check("...and its old address is not the agent's any more", "ws-40" not in dn.get("192.0.2.40", set()), dn.get("192.0.2.40"))
check("agent PC on the VPN: counts during the tunnel it spoke in", dn.get(V5) == {"ws-45"} and a.get(V5) == "Engineers",
      (dn.get(V5), a.get(V5)))
check("...not for a tunnel that began after it last spoke", "ws-46" not in dn.get(V2, set()) and V2 not in a, (dn.get(V2), a.get(V2)))
check("agent stopped and its address now a phone's: dropped at once", "192.0.2.50" not in dn and "192.0.2.50" not in a,
      (dn.get("192.0.2.50"), a.get("192.0.2.50")))
check("agent not heard for over 10 minutes: the domain's sign-ins count again", dn.get("192.0.2.51") == {"ws-old51"}
      and a.get("192.0.2.51") == "Engineers", (dn.get("192.0.2.51"), a.get("192.0.2.51")))
check("the agent comes before the domain's sign-ins (name and person)", dn.get("192.0.2.60") == {"ws-60"}
      and a.get("192.0.2.60") == "Engineers", (dn.get("192.0.2.60"), a.get("192.0.2.60")))
check("the agent says nobody is signed in: the last logon there does not count", "192.0.2.61" not in a, a.get("192.0.2.61"))
check("several people on a shared PC: the logons decide", a.get("192.0.2.62") == "Engineers", a.get("192.0.2.62"))
w = users.why_assigned("192.0.2.60", now)
check("Group from: the agent", w["source"]["pc"] == "WS-60" and w["source"]["pc_how"] == "agent"
      and w["source"]["user"] == "EXAMPLE\\pat" and w["source"]["user_how"] == "agent", w["source"])
w = users.why_assigned("192.0.2.61", now)
check("...and why the logon is not used", w["source"]["user_how"] == "agent_nobody", w["source"])
check("the device's user and name from the agent", agentident.the_user(agentident.at("192.0.2.60", now, S)) == "EXAMPLE\\pat")
agentident._STATE, agentident._BY_IP = {}, None

# a phone's card on a PC's sign-in (it had the PC's address earlier): never carried, and not noted to begin with
P1, G, L = "02:00:5e:00:53:a1", "00:00:5e:00:53:a2", "06:00:5e:00:53:a3"   # private phone MAC, a phone's global MAC, a laptop's random Wi-Fi MAC
check("a card heard at the address 2 hours before the sign-in is not the signing-in device's",
      users._card_at({"192.0.2.80": (P1, now - 7200)}, "192.0.2.80", now) is None)
check("...one heard there within 10 minutes is", users._card_at({"192.0.2.80": (G, now - 60)}, "192.0.2.80", now) == G
      and users._card_at({"192.0.2.80": (G, now + 30)}, "192.0.2.80", now) == G)
check("private MACs and phones are never carried; a global PC card is", users.no_carry(P1, Ident2()) and users.no_carry(L, Ident2())
      and not users.no_carry(M, Ident2()))
Ident2.sense[G] = {"first": now - 86400, "kind": "Phone"}
check("...nor a phone with a global MAC", users.no_carry(G, Ident2()))
Ident2.mac_of.update({"192.0.2.81": P1, "192.0.2.83": G, "192.0.2.84": L})
users._load()["computers"].update({"192.0.2.80": {"name": "WS-80", "t": now - 1500, "mac": P1},   # stored before this fix
                                   "192.0.2.82": {"name": "WS-82", "t": now - 1500, "mac": G},
                                   "192.0.2.84": {"name": "WS-84", "t": now - 600, "mac": L}})
binds4 = {"192.0.2.80": {"user": "sam", "t": now - 1500, "groups": ["Mechanical Engineers"], "mac": P1},
          "192.0.2.84": {"user": "pat", "t": now - 600, "groups": ["Mechanical Engineers"], "mac": L}}
users._load()["bindings"].update(binds4)
dn = users.device_names(Ident2(), now)
a = users.assignments({**binds2, **binds3, **binds4}, now)
check("the phone at a new address does not take the PC's name or person (private MAC)", "192.0.2.81" not in dn
      and "192.0.2.81" not in a, (dn.get("192.0.2.81"), a.get("192.0.2.81")))
check("...nor a phone with a global MAC", "192.0.2.83" not in dn, dn.get("192.0.2.83"))
check("a Windows laptop with a random Wi-Fi MAC keeps its sign-in at its own address", dn.get("192.0.2.84") == {"ws-84"}
      and a.get("192.0.2.84") == "Engineers", (dn.get("192.0.2.84"), a.get("192.0.2.84")))
w = users.why_assigned("192.0.2.81", now)
check("...and the phone's page says nothing came from the PC", w["chosen"] is None and w["source"]["pc"] is None
      and w["source"]["user"] is None, w["source"])
devices.Ident, vpnusers._index, vpnusers.is_vpn = _ident, _idx, _isv
# a card last heard at an address an hour or more before a computer signed in there is not the card there now
_sd = devices.sense_devices
devices.sense_devices = lambda: {P1: {"ips": {"192.0.2.90": now - 7200}}, G: {"ips": {"192.0.2.91": now - 60}}}
users._load()["computers"].update({"192.0.2.90": {"name": "WS-90", "t": now - 60},
                                   "192.0.2.91": {"name": "WS-91", "t": now - 600}})
i = devices.Ident()
check("a stale card is not shown at a computer's address; a fresh one is", "192.0.2.90" not in i.mac_of
      and i.mac_of.get("192.0.2.91") == G, i.mac_of)
devices.sense_devices = _sd

print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
