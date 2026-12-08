#!/usr/bin/env python3
"""Settings API (Time, Network) against the dev server, with wsa-system in a fake root (see tests/test_webui.sh).
Usage: test_settings_api.py URL ROOT CMDLOG"""
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request

base, root, cmdlog = sys.argv[1:4]
fails = 0


def session(user, pw):
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
    call(op, "POST", "/api/auth/login", {"username": user, "password": pw})
    return op


def call(op, method, path, body=None):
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


def cmds():
    try:
        with open(cmdlog) as f:
            return f.read()
    except OSError:
        return ""


def rd(path):
    with open(root + path) as f:
        return f.read()


ad, hd = session("admin", "admin"), session("helpdesk", "helpdesk")
st, t = call(hd, "GET", "/api/settings/time")
check("time: zone, sync, servers", st == 200 and t["zone"] == "Europe/London" and t["synced"] and t["ntp"] == []
      and "Europe/London" in t["zones"] and t["server"] == "0.debian.pool.ntp.org", t)
check("help desk cannot change the time", call(hd, "PUT", "/api/settings/time", {"zone": "UTC", "ntp": []})[0] == 403)
st, t = call(ad, "PUT", "/api/settings/time", {"zone": "Europe/London", "ntp": ["dc1.example.org", "10.0.0.10"]})
check("time saved through the helper", st == 200 and t["ntp"] == ["dc1.example.org", "10.0.0.10"]
      and "timedatectl set-timezone Europe/London" in cmds(), (st, t, cmds()))
st, e = call(ad, "PUT", "/api/settings/time", {"zone": "Nowhere/City", "ntp": []})
check("unknown zone: the helper's message", st == 422 and "zone" in e.get("detail", "").lower(), (st, e))

st, n = call(hd, "GET", "/api/settings/network")
check("network: self-check on by default", n.get("selfcheck") is True, n)
check("network: every IPv4 address listed", n.get("v4") == ["192.168.137.133/24"] and "link_local" in n, n)
check("network: port, DHCP, address, DNS", st == 200 and n["iface"] == "ens33" and n["managed"] and n["mode"] == "dhcp"
      and n["address"] == "192.168.137.133/24" and n["dns"] == ["192.168.137.2"] and n["pending"] is None, n)
body = {"hostname": n["hostname"], "mode": "static", "address": "192.168.137.50/24", "gateway": "10.1.1.1", "dns": []}
st, e = call(ad, "PUT", "/api/settings/network", body)
check("bad gateway refused before anything changes", st == 422 and "gateway" in e.get("detail", "")
      and "inet dhcp" in rd("/etc/network/interfaces"), (st, e))
st_w, wd = call(hd, "GET", "/api/settings/watchdog")
check("watchdog: off by default, help desk can look", st_w == 200 and wd["on"] is False, (st_w, wd))
check("help desk cannot turn the watchdog on", call(hd, "PUT", "/api/settings/watchdog", {"on": True})[0] == 403)
st_w, e = call(ad, "PUT", "/api/settings/watchdog", {"on": True})
check("watchdog: no hardware here: refused with the reason", st_w == 422 and "no hardware watchdog" in str(e).lower(), (st_w, e))
check("help desk cannot change the network", call(hd, "PUT", "/api/settings/network", body)[0] == 403)
st, r = call(ad, "PUT", "/api/settings/network", {**body, "gateway": "192.168.137.2", "dns": ["192.168.137.2"]})
check("fixed address: applied on trial", st == 200 and r["network"] and r["new_ip"] == "192.168.137.50"
      and "address 192.168.137.50/24" in rd("/etc/network/interfaces"), (st, r))
st, n = call(hd, "GET", "/api/settings/network")
check("trial shown with time left", n["pending"] and 0 < n["pending"]["left"] <= 120 and n["pending"]["now"] == "192.168.137.50", n)
st, r = call(ad, "POST", "/api/settings/network/keep")
check("kept", st == 200 and r["pending"] is None and "stop wsa-net-revert.timer" in cmds(), (st, r))
check("nothing to undo", call(ad, "POST", "/api/settings/network/undo")[0] == 409)
st, r = call(ad, "PUT", "/api/settings/network", {"hostname": "filter-2", "mode": "static", "address": "192.168.137.50/24",
                                                    "gateway": "192.168.137.2", "dns": ["192.168.137.2"]})
check("host name only: no network trial", st == 200 and r["changed"] == ["hostname"] and not r["network"]
      and "hostnamectl set-hostname filter-2" in cmds(), (st, r))
st, r = call(ad, "PUT", "/api/settings/network", {"hostname": "filter-2", "mode": "static", "address": "192.168.137.50/24",
                                                    "gateway": "192.168.137.2", "dns": ["192.168.137.2"],
                                                    "domain": "example.com", "search": ["corp.local", "example.com"]})
st2, n = call(hd, "GET", "/api/settings/network")
check("domain and search domains: no network trial", st == 200 and "domain" in r["changed"] and not r["network"]
      and n["search"] == ["corp.local", "example.com"] and n["dns"] == ["192.168.137.2"], (st, r, n))
check("bad search domain refused", call(ad, "PUT", "/api/settings/network", {"hostname": "filter-2", "mode": "static",
      "address": "192.168.137.50/24", "gateway": "192.168.137.2", "dns": ["192.168.137.2"], "search": ["bad_name"]})[0] == 422)
st, r = call(ad, "PUT", "/api/settings/network", {"hostname": "filter-2", "mode": "dhcp", "address": "", "gateway": "", "dns": []})
check("back to DHCP on trial, then undone", st == 200 and r["network"] and call(ad, "POST", "/api/settings/network/undo")[0] == 200
      and "address 192.168.137.50/24" in rd("/etc/network/interfaces"), (st, r))
_, log = call(ad, "GET", "/api/adminlog?action=settings")
check("changes in the admin log", {x.get("what") for x in log.get("rows", [])} >= {"time", "network", "network kept", "network undone"}, log)

# the web interface tab
st, w = call(hd, "GET", "/api/settings/web")
check("web: port, everyone, standard times", st == 200 and w["configured_port"] == 8443 and w["allow"] == []
      and w["idle_minutes"] == 60 and w["session_hours"] == 8 and w["client"] == "127.0.0.1", w)
wb = {"port": 8443, "allow": ["192.168.137.0/24"], "idle_minutes": 30, "session_hours": 4}
check("help desk cannot change it", call(hd, "PUT", "/api/settings/web", wb)[0] == 403)
check("odd times refused", call(ad, "PUT", "/api/settings/web", {**wb, "idle_minutes": 7})[0] == 422)
check("not a network refused", call(ad, "PUT", "/api/settings/web", {**wb, "allow": ["nonsense"]})[0] == 422)
st, r = call(ad, "PUT", "/api/settings/web", wb)
check("saved (the box itself may always open it)", st == 200 and r["saved"] and r["port"] is None
      and call(hd, "GET", "/api/settings/web")[1]["allow"] == ["192.168.137.0/24"], (st, r))
st, e = call(ad, "PUT", "/api/settings/web", {**wb, "port": 443})
check("block page port refused by the helper", st == 422 and "443" in e.get("detail", ""), (st, e))
st, r = call(ad, "PUT", "/api/settings/web", {**wb, "port": 9443})
check("new port on trial", st == 200 and r["port"] == 9443 and "WSA_WEB_PORT=9443" in rd("/etc/wsa/web.env")
      and "restart wsa-web.service" in cmds(), (st, r))
st, pd = call(hd, "GET", "/api/settings/pending")
check("trial in the banner's list", st == 200 and pd["web"] and pd["web"]["port"] == 9443 and pd["network"] is None, pd)
st, r = call(ad, "POST", "/api/settings/web/undo")
check("port undone", st == 200 and "WSA_WEB_PORT=8443" in rd("/etc/wsa/web.env")
      and call(hd, "GET", "/api/settings/pending")[1]["web"] is None, (st, r))
call(ad, "PUT", "/api/settings/web", {**wb, "allow": []})
_, log = call(ad, "GET", "/api/adminlog?action=settings")
check("web changes in the admin log", {x.get("what") for x in log.get("rows", [])} >= {"web interface", "web port undone"}, log)
# How this box is connected (in line / DNS server / gateway / watch only)
st, cn = call(hd, "GET", "/api/settings/connection")
check("connection: in line unless set", st == 200 and cn["mode"] == "inline" and "dns" in cn["available"]
      and cn["dns"]["suggested"] == ["192.168.137.2"], cn)
st, e = call(hd, "PUT", "/api/settings/connection", {"mode": "dns"})
check("connection: helpdesk cannot change it", st == 403, (st, e))
st, e = call(ad, "PUT", "/api/settings/connection", {"mode": "dns", "upstream": ["127.0.0.1"]})
check("connection: loopback refused as upstream", st == 422, (st, e))
st, e = call(ad, "PUT", "/api/settings/connection", {"mode": "dns", "upstream": ["not-an-ip"]})
check("connection: a name refused as upstream", st == 422, (st, e))
st, cn = call(ad, "PUT", "/api/settings/connection", {"mode": "dns"})
conf = json.loads(rd("/etc/wsa/dnsserver.json"))
check("connection: DNS server on, asking the box's own DNS servers", st == 200 and cn["mode"] == "dns"
      and conf["enabled"] is True and conf["upstream"] == ["192.168.137.2"] and "192.168.0.0/16" in conf["allow"]
      and "0.0.0.0/0" not in conf["allow"], (st, cn, conf))
st, cn = call(ad, "PUT", "/api/settings/connection", {"mode": "dns", "upstream": ["192.0.2.53", "192.0.2.54", "192.0.2.53"]})
check("connection: own upstream servers, no duplicates", st == 200
      and json.loads(rd("/etc/wsa/dnsserver.json"))["upstream"] == ["192.0.2.53", "192.0.2.54"], (st, cn))
st, cn = call(ad, "PUT", "/api/settings/connection", {"mode": "inline", "upstream": ["192.0.2.53"]})
check("connection: back in line, DNS server off", st == 200 and cn["mode"] == "inline"
      and json.loads(rd("/etc/wsa/dnsserver.json"))["enabled"] is False, (st, cn))
import os  # noqa: E402
import shutil  # noqa: E402
os.makedirs(root + "/usr/local/lib/wsa", exist_ok=True)
shutil.copy(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "systemd", "wsa-dns.nft"),
            root + "/usr/local/lib/wsa/wsa-dns.nft")
st, cn = call(ad, "PUT", "/api/settings/connection", {"mode": "gateway", "upstream": ["192.0.2.53"]})
if st == 422 and "default route" in cn.get("detail", "").lower():
    print("ok   connection: gateway on a stick (skipped: no default route here)")
else:
    check("connection: gateway on a stick on, with the DNS server", st == 200 and cn["mode"] == "gateway" and cn["gateway_on"]
          and json.loads(rd("/etc/wsa/dnsserver.json"))["enabled"] is True and "masquerade" in rd("/etc/wsa/gateway.nft")
          and "enable -q wsa-gateway.service" in cmds(), (st, cn))
    st, cn = call(ad, "PUT", "/api/settings/connection", {"mode": "inline"})
    check("connection: gateway off again when back in line, DNS servers kept", st == 200 and not cn["gateway_on"]
          and "nft delete table inet wsa_gw" in cmds() and cn["dns"]["upstream"] == ["192.0.2.53"]
          and json.loads(rd("/etc/wsa/dnsserver.json"))["enabled"] is False, (st, cn))
# watch only: a free port for the mirror copies (not the management port)
net = os.path.join(os.path.dirname(root), "sysnet")
for n in ("enp3s0", "enp9s0"):
    os.makedirs(os.path.join(net, n, "device"), exist_ok=True)
    with open(os.path.join(net, n, "type"), "w") as f:
        f.write("1\n")
st, cn = call(ad, "GET", "/api/settings/connection")
check("connection: free ports for watch only (not the management port)", "watch" in cn["available"]
      and [p["name"] for p in cn["watch"]["ports"]] == ["enp9s0"], cn.get("watch"))
st, e = call(ad, "PUT", "/api/settings/connection", {"mode": "watch", "port": "enp3s0"})
check("connection: watch only refuses the management port", st == 422, (st, e))
st, cn = call(ad, "PUT", "/api/settings/connection", {"mode": "watch", "port": "enp9s0"})
check("connection: watch only on, DNS server off, intrusion detection told the port", st == 200 and cn["mode"] == "watch"
      and json.loads(rd("/etc/wsa/watch.json")) == {"enabled": True, "port": "enp9s0"}
      and json.loads(rd("/etc/wsa/dnsserver.json"))["enabled"] is False and rd("/etc/wsa/capture.env") == "lan=enp9s0\nlan2=\n"
      and cn["watch"]["port"] == "enp9s0", (st, cn))
st, cn = call(ad, "PUT", "/api/settings/connection", {"mode": "inline"})
check("connection: watch only off again, port remembered", st == 200 and cn["watch"]["port"] == "enp9s0"
      and json.loads(rd("/etc/wsa/watch.json"))["enabled"] is False and not os.path.exists(root + "/etc/wsa/capture.env"),
      (st, cn))
for n in ("enp3s0", "enp9s0"):
    shutil.rmtree(os.path.join(net, n))
_, log = call(ad, "GET", "/api/adminlog")
check("connection changes in the admin log", any(x.get("action") == "connection-mode" for x in log.get("rows", [])), log)
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
