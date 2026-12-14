#!/usr/bin/env python3
"""VPN users by name (vpnusers.py): the firewall's SSL-VPN tunnel-up/down syslog -> who had which tunnel address
when; pool addresses named by that person at the time of each event, never after the firewall; first use judged
for the person, not the address. In-process, then (with a URL) the listener of a running web interface.
Usage: test_vpnusers.py [URL]"""
import http.cookiejar
import json
import os
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.request

tmp = tempfile.mkdtemp()
os.environ.update(WSA_STATE_DIR=tmp, WSA_LOG_DIR=tmp, WSA_VPN_LISTEN="0", WSA_DETECT_CONF=os.path.join(tmp, "detect.json"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb import detect, users, vpnusers as V  # noqa: E402
from wsaweb.activity import Event  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


FW = "192.0.2.1"


def line(action, user, ip, t=None, logid=None, ttype="ssl-tunnel"):
    logid = logid or ("0101039947" if action == "up" else "0101039948")
    et = f" eventtime={int(t * 1e9)}" if t else ""
    return (f'<189>date=2026-12-13 time=10:00:00 devname="FW1" devid="FGT100F0000000"{et} tz="-0500" logid="{logid}" '
            f'type="event" subtype="vpn" level="information" vd="root" logdesc="SSL VPN tunnel {action}" '
            f'action="tunnel-{action}" tunneltype="{ttype}" tunnelid=12 remip=203.0.113.7 tunnelip={ip} user="{user}" '
            f'group="VPN Users" dst_host="N/A" reason="N/A" msg="SSL tunnel {action}"').encode()


# ---- parsing ----
p = V.parse(line("up", "pat", "198.51.100.150").decode())
check("tunnel-up parsed", p and p["action"] == "up" and p["user"] == "pat" and p["ip"] == "198.51.100.150"
      and p["remip"] == "203.0.113.7", p)
check("tunnel-down parsed", V.parse(line("down", "pat", "198.51.100.150").decode())["action"] == "down")
check("web mode (no tunnel address) skipped", V.parse(line("up", "pat", "198.51.100.150", ttype="ssl-web").decode()) is None)
check("other events skipped", V.parse('logid="0100032001" action="login" user="admin"') is None)
check("eventtime in nanoseconds", V.parse(line("up", "pat", "198.51.100.150", t=1765000000).decode())["t"] == 1765000000)
check("no tunnel address: skipped", V.parse('logid="0101039947" action="tunnel-up" user="pat" tunnelip=(null)') is None)

# ---- only from the listed firewall ----
with open(V.CONF, "w") as f:
    json.dump({"pools": ["198.51.100.100-198.51.100.200"], "senders": [FW], "port": 5514}, f)
V.reset()
now = int(time.time())
check("not from a listed address: dropped", not V.take(line("up", "eve", "198.51.100.150"), "192.0.2.66", now - 7200))
check("...and noted for the settings page", V.status()["unknown"][0]["ip"] == "192.0.2.66")
check("from the firewall: kept", V.take(line("up", "pat", "198.51.100.150"), FW, now - 7200))
V.take(line("down", "pat", "198.51.100.150"), FW, now - 3600)
V.take(line("up", "sam", "198.51.100.150"), FW, now - 1800)     # the same address, someone else, later
V.take(line("up", "pat", "198.51.100.151"), FW, now - 600)      # pat again, another address

check("who had it then (pat)", V.user_at("198.51.100.150", now - 5000) == "pat")
check("who had it then (sam, after reuse)", V.user_at("198.51.100.150", now - 100) == "sam")
check("nobody in the gap", V.user_at("198.51.100.150", now - 2700) is None)
check("label", V.label("198.51.100.150", now - 5000) == "VPN: pat" and V.label("198.51.100.150", now - 2700) == "VPN user")
check("in a pool, nobody yet: VPN user", V.is_vpn("198.51.100.199") and V.label("198.51.100.199") == "VPN user")
check("outside the pools: not VPN", not V.is_vpn("192.0.2.50"))
check("subject: the person", V.subject("198.51.100.150", now - 5000) == "vpn:pat"
      and V.subject("198.51.100.151", now) == "vpn:pat" and V.subject("192.0.2.50", now) == "192.0.2.50")
V.reset()
check("kept across restarts", V.user_at("198.51.100.150", now - 100) == "sam")
check("open tunnel listed as connected", any(s["user"] == "sam" and s["open"] for s in V.status()["sessions"]))
check("suggests a pool for tunnel addresses outside the pools", V._suggest([]) is None)

# ---- Activity: who was at the address then ----
w = users.who_at("198.51.100.150", now - 5000, {}, {}, {})
check("Activity: the person then", w == {"user": "pat", "domain": "", "vpn": True}, w)
check("Activity: nobody known", users.who_at("198.51.100.150", now - 2700, {}, {}, {}) == {"vpn": True})

# ---- first use follows the person ----
apps = {"nordvpn": "NordVPN"}
seen = {("vpn:pat", "nordvpn")}


def first_seen(subj, app, before):
    return 1 if (subj, app) in seen else None


ev = lambda t, ip: Event(t, "conn", ip, "nordvpn.example", "allow", None, None, None, "tcp", app="nordvpn")  # noqa: E731
cfg = {"ignore": [], "domains": [], "upload_gb": 1}
out = detect.detections([ev(now - 100, "198.51.100.150")], now, lambda n: False, apps, first_seen, cfg,
                        subject_of=V.subject)
check("first use: sam is new on the address pat used before", [a["id"] for a in out] == ["first_vpn|vpn:sam|nordvpn"]
      and out[0]["device"] == "198.51.100.150" and out[0]["vpn_user"] == "sam", out)
out = detect.detections([ev(now - 300, "198.51.100.151")], now, lambda n: False, apps, first_seen, cfg,
                        subject_of=V.subject)
check("first use: pat on a new address is not new", out == [], out)

# ---- big uploads and other per-device totals follow the person ----
up = lambda t, ip, n: Event(t, "end", ip, "files.example.org", "end", None, None, None, "tcp", bytes_up=n)  # noqa: E731
cfg1 = {"ignore": [], "domains": [], "upload_gb": 1}
out = detect.detections([up(now - 6000, "198.51.100.150", 6 * 10**8), up(now - 100, "198.51.100.150", 6 * 10**8)], now,
                        lambda n: False, {}, first_seen, cfg1, subject_of=V.subject)
check("big upload: two people on one address are not added together", out == [], out)
out = detect.detections([up(now - 6000, "198.51.100.150", 6 * 10**8), up(now - 300, "198.51.100.151", 6 * 10**8)], now,
                        lambda n: False, {}, first_seen, cfg1, subject_of=V.subject)
check("big upload: one person on two addresses is", [a["id"] for a in out] == ["big_upload|vpn:pat|files.example.org"]
      and out[0]["vpn_user"] == "pat" and out[0]["device"] == "198.51.100.151", out)

# ---- intrusion silences on a tunnel address follow the person ----
from wsaweb import ids  # noqa: E402
q = ids.silencer([{"sid": 2400001, "device": "vpn:pat", "sig": "x", "user": "admin", "t": now}])
check("silence: pat's alert on any of pat's addresses", q(2400001, "198.51.100.150", "x", now - 5000)
      and q(2400001, "198.51.100.151", "x", now - 100))
check("silence: not sam's on the same address", not q(2400001, "198.51.100.150", "x", now - 100))
qf = ids.silencer([{"family": "ET CINS Active Threat Intelligence Poor Reputation IP", "device": "vpn:pat", "user": "a", "t": now}])
check("family silence follows the person", qf(1, "198.51.100.151", "ET CINS Active Threat Intelligence Poor Reputation IP group 9", now - 100)
      and not qf(1, "198.51.100.150", "ET CINS Active Threat Intelligence Poor Reputation IP group 9", now - 100))

# ---- the listener in a running web interface ----
if len(sys.argv) > 1:
    base = sys.argv[1]
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                     urllib.request.ProxyHandler({}))

    def call(method, path, body=None):
        req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with op.open(req) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
    st, s = call("GET", "/api/vpnusers")
    check("API: off by default", st == 200 and s["senders"] == [] and s["listen"] is None, s)
    check("API: a bad range refused", call("PUT", "/api/vpnusers", {"pools": ["198.51.100.300-1"], "senders": []})[0] == 422)
    check("API: a bad sender refused", call("PUT", "/api/vpnusers", {"pools": [], "senders": ["fw.example"]})[0] == 422)
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.bind(("127.0.0.1", 0))
    port = sk.getsockname()[1]
    sk.close()
    st, s = call("PUT", "/api/vpnusers", {"pools": ["198.51.100.100-198.51.100.200"], "senders": ["127.0.0.1"], "port": port})
    check("API: saved", st == 200 and s["senders"] == ["127.0.0.1"] and s["port"] == port, s)
    for _ in range(40):
        s = call("GET", "/api/vpnusers")[1]
        if s["listen"]:
            break
        time.sleep(0.25)
    check("listening on the given address and port", s["listen"] == ["127.0.0.1", port], s)
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.sendto(line("up", "pat", "198.51.100.120"), ("127.0.0.1", port))
    sk.close()
    for _ in range(40):
        s = call("GET", "/api/vpnusers")[1]
        if s["sessions"] and s["events"]:   # the count goes up just after the tunnel is saved
            break
        time.sleep(0.25)
    check("a tunnel event arrives", s["sessions"] and s["sessions"][0]["user"] == "pat" and s["events"] == 1, s)
    names = call("GET", "/api/devices/names")[1]
    check("device named by the VPN user", names["auto"].get("198.51.100.120") == "VPN: pat", names)
    st, r = call("POST", "/api/ids/silence", {"sid": 2400001, "device": "198.51.100.120", "sig": "ET TEST", "t": int(time.time())})
    check("silence on a tunnel address is kept for the person", st == 200 and r["silenced"][-1]["device"] == "vpn:pat", r)
    check("...and can be undone", call("DELETE", "/api/ids/silence?sid=2400001&device=vpn:pat")[0] == 200)
    call("PUT", "/api/vpnusers", {"pools": [], "senders": [], "port": 5514})

print("vpn users:", "all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
