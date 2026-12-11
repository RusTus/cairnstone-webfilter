#!/usr/bin/env python3
"""Ports and hardware health: roles, link, speed and live traffic from a fake /sys/class/net; which way traffic goes;
temperatures and fans from a fake /sys/class/hwmon; disks with SMART from a stand-in smartctl; the wall alerts.
Against a running dev server (see tests/test_webui.sh). Usage: test_health.py URL TMP"""
import http.cookiejar
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.request

base, tmp = sys.argv[1], sys.argv[2]
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
fails = 0
NET, HW, BLK, SM = (os.path.join(tmp, x) for x in ("sysnet", "hwmon", "block", "smart"))


def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def w(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(str(text) + "\n")


def port(name, bus, carrier, speed, rx, tx, up=True):
    d = os.path.join(NET, name)
    os.makedirs(os.path.join(tmp, "pci", bus), exist_ok=True)
    os.makedirs(d, exist_ok=True)
    if not os.path.exists(os.path.join(d, "device")):
        os.symlink(os.path.join(tmp, "pci", bus), os.path.join(d, "device"))
    w(os.path.join(d, "type"), 1)
    w(os.path.join(d, "flags"), "0x1003" if up else "0x1002")
    w(os.path.join(d, "carrier"), carrier)
    w(os.path.join(d, "speed"), speed)
    w(os.path.join(d, "statistics", "rx_bytes"), rx)
    w(os.path.join(d, "statistics", "tx_bytes"), tx)


sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
bconf = os.path.join(tmp, "bridge")
bsaved = open(bconf).read()
w(bconf, "wan=enp1s0\nlan=enp2s0")
port("enp1s0", "0000:01:00.0", 1, 1000, 1000, 500)
port("enp2s0", "0000:02:00.0", 1, 1000, 2000, 900)
port("enp3s0", "0000:03:00.0", 1, 100, 10, 10)
port("enp4s0", "0000:04:00.0", 0, -1, 0, 0)
os.makedirs(os.path.join(NET, "wlan0", "wireless"), exist_ok=True)         # Wi-Fi: not a port here
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, v = call("GET", "/api/health/ports")
names = [p["name"] for p in v["ports"]]
by = {p["name"]: p for p in v["ports"]}
check("wired ports listed, in bus order", st == 200 and names == ["enp1s0", "enp2s0", "enp3s0", "enp4s0"], names)
check("roles from the bridge and the default route", by["enp1s0"]["role"] == "wan" and by["enp2s0"]["role"] == "lan"
      and by["enp3s0"]["role"] == "mgmt" and by["enp4s0"]["role"] is None, [p["role"] for p in v["ports"]])
check("link and speed", by["enp1s0"]["link"] and by["enp1s0"]["speed"] == 1000 and not by["enp4s0"]["link"]
      and by["enp4s0"]["speed"] is None)
check("no bridge: traffic does not go through the filter", v["path"]["way"] == "none", v["path"])
w(os.path.join(tmp, "ports.suggested"), "mgmt=enp3s0\nwan=enp1s0\nlan=enp2s0\n")
sg = call("GET", "/api/health/ports")[1]["path"]["suggested"]
check("no bridge: the installer's suggested ports are offered", sg == {"wan": "enp1s0", "lan": "enp2s0"}, sg)
applied = os.path.join(tmp, "applied")
st, r = call("POST", "/api/health/bridge", {"wan": "enp3s0", "lan": "enp2s0"})
check("set up: the management port is refused", st == 422 and not os.path.exists(applied), (st, r))
st, r = call("POST", "/api/health/bridge", {"wan": "enp1s0", "lan": "enp1s0"})
check("set up: the same port twice is refused", st == 422 and not os.path.exists(applied), (st, r))
st, r = call("POST", "/api/health/bridge", {"wan": "enp1s0;reboot", "lan": "enp2s0"})
check("set up: a strange port name is refused", st == 422 and not os.path.exists(applied), (st, r))
st, r = call("POST", "/api/health/bridge", {"wan": "enp1s0", "lan": "enp2s0"})
check("set up: runs wsa-bridge apply WAN LAN", st == 200 and open(applied).read().split() == ["enp1s0", "enp2s0"], (st, r))
os.unlink(applied)
time.sleep(0.6)
w(os.path.join(NET, "enp1s0", "statistics", "rx_bytes"), 1000 + 1_000_000)
st, v = call("GET", "/api/health/ports")
r = {p["name"]: p for p in v["ports"]}["enp1s0"]["rate"]
check("live traffic from the counters", r and 500_000 < r["rx"] < 1_700_000 and r["tx"] == 0, r)

br = os.path.join(NET, "br0")
os.makedirs(os.path.join(br, "bridge"), exist_ok=True)
os.makedirs(os.path.join(br, "brif"), exist_ok=True)
w(os.path.join(br, "operstate"), "up")
gs = os.path.join(tmp, "guard.state")
w(gs, "mode=inline\nreason=healthy")
check("inline: through the filter", call("GET", "/api/health/ports")[1]["path"]["way"] == "filter")
bnow = open(bconf).read()
check("a confirmed bridge is not flagged", call("GET", "/api/health/ports")[1]["path"]["unconfirmed"] is False)
w(bconf, bnow.rstrip("\n") + "\nconfirmed=no\n")
check("not confirmed yet: flagged (it would be removed again)", call("GET", "/api/health/ports")[1]["path"]["unconfirmed"] is True)
w(bconf, bnow.rstrip("\n") + f"\nconfirmed=no\napplied={int(time.time()) - 30}\n")
ri = call("GET", "/api/health/ports")[1]["path"]["revert_in"]
check("not confirmed: counts down to the removal", ri is not None and 85 <= ri <= 90, ri)
st, r = call("POST", "/api/health/bridge", {"wan": "enp1s0", "lan": "enp2s0"})
check("set up: refused while a bridge is there", st == 409, (st, r))
st, r = call("POST", "/api/health/confirm")
check("Keep the bridge runs wsa-bridge confirm", st == 200 and os.path.exists(os.path.join(tmp, "confirmed")), (st, r))
w(bconf, bnow)
st, r = call("POST", "/api/health/swap")
check("swap WAN and LAN: refused while the bridge has no ports", st == 409 and not os.path.exists(os.path.join(tmp, "swapped")), (st, r))
for n in ("enp1s0", "enp2s0"):
    os.makedirs(os.path.join(br, "brif", n), exist_ok=True)
st, r = call("POST", "/api/health/swap")
check("swap WAN and LAN: runs the bridge tool", st == 200 and os.path.exists(os.path.join(tmp, "swapped")), (st, r))

# a second pair (a 4-port bypass card): two more ports in a bridge of their own
paired = os.path.join(tmp, "paired")
port("enp5s0", "0000:05:00.0", 1, 1000, 0, 0)
check("no second pair yet", call("GET", "/api/health/ports")[1]["path"]["pair2"] is None)
st, r = call("POST", "/api/health/bridge/pair", {"wan": "enp1s0", "lan": "enp4s0"})
check("second pair: a port of the first pair is refused", st == 422 and not os.path.exists(paired), (st, r))
st, r = call("POST", "/api/health/bridge/pair", {"wan": "enp3s0", "lan": "enp4s0"})
check("second pair: the management port is refused", st == 422 and not os.path.exists(paired), (st, r))
st, r = call("POST", "/api/health/bridge/pair", {"wan": "enp4s0", "lan": "enp5s0"})
check("second pair: runs wsa-bridge add-pair WAN LAN", st == 200 and open(paired).read().split() == ["add-pair", "enp4s0", "enp5s0"], (st, r))
w(bconf, bnow.rstrip("\n") + "\nwan2=enp4s0\nlan2=enp5s0\nconfirmed2=no\n")
br1 = os.path.join(NET, "br1")
for n in ("enp4s0", "enp5s0"):
    os.makedirs(os.path.join(br1, "brif", n), exist_ok=True)
os.makedirs(os.path.join(br1, "bridge"), exist_ok=True)
w(os.path.join(br1, "operstate"), "up")
w(os.path.join(br1, "flags"), "0x1003")
v = call("GET", "/api/health/ports")[1]
p2, by = v["path"]["pair2"], {p["name"]: p for p in v["ports"]}
check("second pair shown: its ports, through the filter, waiting to be kept",
      p2 == {"wan": "enp4s0", "lan": "enp5s0", "way": "filter", "up": True, "unconfirmed": True}, p2)
check("second pair's port roles", by["enp4s0"]["role"] == "wan2" and by["enp5s0"]["role"] == "lan2", by["enp4s0"])
st, r = call("POST", "/api/health/bridge/pair", {"wan": "enp4s0", "lan": "enp5s0"})
check("second pair: refused when already set up", st == 409, (st, r))
os.unlink(os.path.join(tmp, "swapped"))
st, r = call("POST", "/api/health/swap?pair=2")
check("swap the second pair: wsa-bridge swap 2", st == 200 and open(os.path.join(tmp, "swapped")).read().split() == ["swap", "2"], (st, r))
os.unlink(paired)
st, r = call("DELETE", "/api/health/bridge/pair")
check("remove the second pair: wsa-bridge remove-pair", st == 200 and open(paired).read().split() == ["remove-pair"], (st, r))
shutil.rmtree(br1)
shutil.rmtree(os.path.join(NET, "enp5s0"))
w(bconf, bnow)
# which way round: the router (the box's gateway) heard on the LAN port means the cables are swapped
sense = os.path.join(tmp, "sense.json")
sense_saved = open(sense).read() if os.path.exists(sense) else None
w(os.path.join(tmp, "route"), "Iface\tDestination\tGateway\tFlags\nbr0\t00000000\t010200C0\t0003")
now = int(time.time())


def sense_with(router_side, others):
    devs = {"00:00:5e:00:53:01": {"mac": "00:00:5e:00:53:01", "last": now, "ips": {"192.0.2.1": now}, "names": {}, "side": router_side}}
    for i, side in enumerate(others):
        m = f"00:00:5e:00:53:{0x20 + i:02x}"
        devs[m] = {"mac": m, "last": now, "ips": {f"192.0.2.{20 + i}": now}, "names": {}, "side": side}
    if router_side is None:
        del devs["00:00:5e:00:53:01"]
    w(sense, json.dumps({"version": 1, "devices": devs}))
    time.sleep(0.05)
    return call("GET", "/api/health/ports")[1]["orientation"]


o = sense_with("wan", ["lan"] * 3)
check("router on the WAN side: the right way round", o and not o["suspect"] and o["router"]["side"] == "wan", o)
o = sense_with("lan", ["lan"] * 20 + ["wan"])
check("router on the LAN side: wrong way round", o and o["suspect"] and o["why"] == "router" and o["router"]["ip"] == "192.0.2.1", o)
st, feed = call("GET", "/api/wall/feed")
sw = [a for a in feed.get("alerts", []) if a.get("id") == "ports|swapped"] if st == 200 else []
check("wrong way round: on the wall screen", len(sw) == 1 and "192.0.2.1" in sw[0]["detail"], (st, sw))
# the detector notes the port too: a swap shows at once, without waiting to hear the router again
bconf_saved = open(os.path.join(tmp, "bridge")).read() if os.path.exists(os.path.join(tmp, "bridge")) else None
w(os.path.join(tmp, "bridge"), "wan=enp1s0\nlan=enp2s0\nconfirmed=yes")
d = json.load(open(sense))
d["devices"]["00:00:5e:00:53:01"]["port"] = "enp2s0"
w(sense, json.dumps(d)); time.sleep(0.05)
o1 = call("GET", "/api/health/ports")[1]["orientation"]
w(os.path.join(tmp, "bridge"), "wan=enp2s0\nlan=enp1s0\nconfirmed=yes")
o2 = call("GET", "/api/health/ports")[1]["orientation"]
check("after a swap the warning goes at once (side from the port's role now)", o1["suspect"] and not o2["suspect"]
      and o2["router"]["side"] == "wan", (o1, o2))
if bconf_saved is None:
    os.unlink(os.path.join(tmp, "bridge"))
else:
    w(os.path.join(tmp, "bridge"), bconf_saved)
o = sense_with(None, ["wan"] * 8 + ["lan"])
check("router not heard, nearly everything outside: wrong way round", o and o["suspect"] and o["why"] == "devices", o)
o = sense_with(None, ["wan"] * 3 + ["lan"] * 3)
check("router not heard, devices on both sides: no warning", o and not o["suspect"], o)
w(os.path.join(br, "operstate"), "down")
o = sense_with("lan", ["wan"] * 22)
check("nothing plugged into the first pair: no way round to judge", o is None, o)
w(os.path.join(br, "operstate"), "up")
os.unlink(os.path.join(tmp, "route"))
if sense_saved is None:
    os.unlink(sense)
else:
    w(sense, sense_saved)
w(gs, "mode=bypass\nreason=heartbeat old")
p = call("GET", "/api/health/ports")[1]["path"]
check("software fail-open: through the box, unfiltered", p["way"] == "unfiltered" and p["reason"] == "heartbeat old", p)
conf = os.path.join(tmp, "guard.toml")
saved = open(conf).read()
w(conf, saved.replace('[relay]\nkind = "none"', '[relay]\nkind = "parallel"\ninline_byte = 0\nbypass_byte = 0\nfeed_mask = 16'))
p = call("GET", "/api/health/ports")[1]["path"]
check("hardware bypass: around the filter on the relays", p["way"] == "relays" and p["hardware_bypass"], p)
w(conf, saved.rstrip("\n"))
w(os.path.join(br, "operstate"), "down")
w(os.path.join(br, "flags"), "0x1003")
p = call("GET", "/api/health/ports")[1]["path"]
check("bridge up, no link, appliance with a relay board (not turned on): on the relays", p["way"] == "relays"
      and p["bridge"] and not p["hardware_bypass"], p)
w(conf, saved.replace('[relay]\nkind = "none"', '[relay]\nkind = "parallel"\ninline_byte = 0\nbypass_byte = 0\nfeed_mask = 16'))
w(gs, "mode=bypass\nreason=heartbeat old")
p = call("GET", "/api/health/ports")[1]["path"]
check("hardware bypass on, guard in bypass, no link: on the relays", p["way"] == "relays", p)
w(gs, "mode=inline\nreason=ok")
p = call("GET", "/api/health/ports")[1]["path"]
check("hardware bypass on, guard inline, no link: no cable (the relays are not joining)", p["way"] == "nolink", p)
w(conf, saved.rstrip("\n"))
os.unlink(gs)
shutil.rmtree(br)

# sensors: a CPU package, a board chip with one running fan and one unused header; disks
check("no sensors: empty, no problems", call("GET", "/api/health")[1]["temps"] == [])
h0, h1 = os.path.join(HW, "hwmon0"), os.path.join(HW, "hwmon1")
w(os.path.join(h0, "name"), "coretemp")
w(os.path.join(h0, "temp1_label"), "Package id 0")
w(os.path.join(h0, "temp1_input"), 41000)
w(os.path.join(h0, "temp1_max"), 80000)
w(os.path.join(h0, "temp1_crit"), 100000)
w(os.path.join(h0, "temp2_label"), "Core 0")
w(os.path.join(h0, "temp2_input"), 39000)
w(os.path.join(h1, "name"), "nct6793")
w(os.path.join(h1, "temp1_input"), 30000)
w(os.path.join(h1, "temp2_label"), "CPUTIN")
w(os.path.join(h1, "temp2_input"), 128000)   # nothing wired to it
w(os.path.join(h1, "fan1_input"), 2400)
w(os.path.join(h1, "fan2_input"), 0)
w(os.path.join(BLK, "sda", "size"), 976773168)
os.makedirs(os.path.join(BLK, "sda", "device"), exist_ok=True)
w(os.path.join(BLK, "sda", "device", "model"), "Example SSD 500GB")
w(os.path.join(BLK, "sda", "queue", "rotational"), 0)
os.makedirs(os.path.join(BLK, "loop0", "device"), exist_ok=True)
w(os.path.join(BLK, "loop0", "size"), 100)
w(os.path.join(SM, "sda.json"), json.dumps({
    "smart_status": {"passed": True}, "power_on_time": {"hours": 8012}, "temperature": {"current": 31},
    "ata_smart_attributes": {"table": [{"id": 5, "value": 100, "raw": {"value": 14}},
                                       {"id": 177, "value": 93, "raw": {"value": 120}},
                                       {"id": 197, "value": 100, "raw": {"value": 0}}]}}))
st, v = call("GET", "/api/health")
check("CPU package temperature first", st == 200 and v["temps"][0]["label"] == "Package id 0" and v["temps"][0]["c"] == 41
      and v["temps"][0]["crit"] == 100 and v["temps"][0]["chip"] == "CPU", v["temps"][:1])
check("a sensor with nothing wired to it (128 °C) is left out", "CPUTIN" not in [t["label"] for t in v["temps"]], v["temps"])
check("running fan shown, unused header hidden", [f["rpm"] for f in v["fans"]] == [2400], v["fans"])
d = v["disks"]
check("disk with SMART: hours, wear, reallocated", len(d) == 1 and d[0]["model"] == "Example SSD 500GB" and d[0]["ssd"]
      and d[0]["smart"]["hours"] == 8012 and d[0]["smart"]["wear"] == 7 and d[0]["smart"]["reallocated"] == 14, d)
check("space of the system disk", v["space"]["total"] > 0)
check("healthy: no problems", [x for x in v["problems"] if x["id"] != "space"] == [], v["problems"])
feed = call("GET", "/api/wall/feed")[1]
check("healthy: no hardware alert on the wall",
      not any(a["kind"] == "hardware" and a["id"] != "hw|space" for a in feed["alerts"]))

w(os.path.join(h0, "temp1_input"), 101000)
w(os.path.join(h1, "fan1_input"), 0)
v = call("GET", "/api/health")[1]
ids = {p["id"]: p for p in v["problems"]}
check("overheating CPU: critical", ids.get("temp|coretemp/temp1", {}).get("level") == "critical", v["problems"])
check("a fan that stopped: critical", ids.get("fan|nct6793/fan1", {}).get("level") == "critical"
      and any(f["stopped"] for f in v["fans"]), v["fans"])
feed = call("GET", "/api/wall/feed")[1]
hw = [a for a in feed["alerts"] if a["kind"] == "hardware" and a["id"] != "hw|space"]
check("on the wall screen", len(hw) == 2 and all(a["box"] for a in hw) and "overheating" in " ".join(a["title"] for a in hw),
      [a.get("title") for a in hw])
from wsaweb.alerts import describe  # noqa: E402
check("alert text", describe(hw[0]).startswith(hw[0]["title"] + ": "), describe(hw[0]))

# a failing disk (a new disk: SMART is read the first time it is seen)
w(os.path.join(BLK, "sdb", "size"), 1000)
os.makedirs(os.path.join(BLK, "sdb", "device"), exist_ok=True)
w(os.path.join(SM, "sdb.json"), json.dumps({"smart_status": {"passed": False}}))
v = call("GET", "/api/health")[1]
check("failing disk: critical", any(p["id"] == "disk|sdb" and p["level"] == "critical" for p in v["problems"]), v["problems"])
w(bconf, bsaved.rstrip("\n"))
for x in (HW, BLK, SM):
    shutil.rmtree(x)
for n in ("enp1s0", "enp2s0", "enp3s0", "enp4s0", "wlan0"):
    shutil.rmtree(os.path.join(NET, n))
sys.exit(1 if fails else 0)
