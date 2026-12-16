#!/usr/bin/env python3
"""Intrusion detection page and wall alerts (see tests/test_webui.sh; systemctl is a stand-in).
Usage: test_ids.py URL TMPDIR"""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

base, tmp = sys.argv[1], sys.argv[2]
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
fails = 0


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


def eve(t, sid, sig, sev, src, dst, cat="A Network Trojan was detected"):
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(t))
    return json.dumps({"timestamp": ts, "flow_id": 1, "event_type": "alert", "src_ip": src, "src_port": 50000,
                       "dest_ip": dst, "dest_port": 443, "proto": "TCP", "app_proto": "tls",
                       "alert": {"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1, "signature": sig,
                                 "category": cat, "severity": sev}})


check("needs sign-in", call("GET", "/api/ids")[0] == 401)
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, s = call("GET", "/api/ids")
check("off by default, no rules yet", st == 200 and not s["enabled"] and s["rules"]["count"] == 0
      and s["interface"] == "lan0", s)
check("a strange network is refused", call("PUT", "/api/ids", {"enabled": True, "home": ["10.0.0.300/8"]})[0] == 422)
st, s = call("PUT", "/api/ids", {"enabled": True, "home": ["192.0.2.0/24", "10.0.0.0/8", ""]})
check("turn on: rules downloaded, then it runs", st == 200 and s["enabled"] and s["rules"]["count"] == 2
      and s["state"] == "active" and s["home"] == ["192.0.2.0/24", "10.0.0.0/8"], s)
check("settings written for the service", 'HOME_NET="[192.0.2.0/24,10.0.0.0/8]"' in open(f"{tmp}/ids.conf").read())
sysd = json.load(open(f"{tmp}/systemctl.json"))
check("daily rule updates on", sysd["enabled"].get("wsa-ids-update.timer"), sysd)

now = int(time.time()) + 10   # newer than "mark all handled" in the wall test
os.makedirs(f"{tmp}/ids", exist_ok=True)
with open(f"{tmp}/ids/eve.json", "a") as f:
    for line in (eve(now - 5, 2027865, "ET MALWARE Test Trojan Checkin", 1, "192.0.2.10", "203.0.113.9"),
                 eve(now - 4, 2027865, "ET MALWARE Test Trojan Checkin", 1, "192.0.2.10", "203.0.113.9"),
                 eve(now - 3, 2013028, "ET POLICY curl User-Agent Outbound", 1, "192.0.2.12", "203.0.113.20",
                     "Potential Corporate Privacy Violation"),
                 eve(now - 2, 2100498, "GPL ATTACK_RESPONSE id check returned root", 2, "203.0.113.30", "192.0.2.12"),
                 eve(now - 1, 2210000, "SURICATA STREAM 3way handshake wrong seq", 3, "192.0.2.15", "203.0.113.1",
                     "Generic Protocol Command Decode"),
                 eve(now - 9 * 86400, 1, "ET MALWARE Old", 1, "192.0.2.10", "203.0.113.9"),
                 '{"event_type":"stats"}', "not json"):
        f.write(line + "\n")

st, r = call("GET", "/api/ids/alerts?hours=24")
check("alerts listed, newest first, old ones left out", st == 200 and r["total"] == 5
      and r["alerts"][0]["sid"] == 2210000, r.get("total"))
inbound = next(a for a in r["alerts"] if a["sid"] == 2100498)
check("the device is the side on the home network", inbound["device"] == "192.0.2.12" and inbound["other"] == "203.0.113.30")
check("counts by severity", r["by_sev"] == {"1": 3, "2": 1, "3": 1}, r["by_sev"])
check("top rules", r["top_rules"][0]["sid"] == 2027865 and r["top_rules"][0]["count"] == 2, r["top_rules"])
check("device names", "192.0.2.10" in r["names"], r["names"])
check("filter by device", call("GET", "/api/ids/alerts?device=192.0.2.12")[1]["total"] == 2)
check("filter by severity", call("GET", "/api/ids/alerts?sev=2")[1]["total"] == 1)
check("hide rules about ordinary activity", call("GET", "/api/ids/alerts?quiet=false")[1]["total"] == 3)

_, w = call("GET", "/api/wall/feed")
ids = {a["signature"]: a for a in w["alerts"] if a["kind"] == "ids"}
check("wall: serious rules are critical alerts, grouped per device", ids.get("ET MALWARE Test Trojan Checkin", {}).get("level")
      == "critical" and ids["ET MALWARE Test Trojan Checkin"]["count"] == 2, ids)
check("wall: severity 2 is a warning", ids.get("GPL ATTACK_RESPONSE id check returned root", {}).get("level") == "warning")
check("wall: ordinary-activity and low rules stay off", len(ids) == 2, list(ids))
_, ws = call("GET", "/api/wall/settings")
check("wall settings list intrusion detection", ws["levels"].get("ids") == "critical", ws["levels"])
call("PUT", "/api/wall/levels", {"levels": {**ws["levels"], "ids": "off"}})
_, w = call("GET", "/api/wall/feed")
check("wall: can be turned off", not any(a["kind"] == "ids" for a in w["alerts"]))
call("PUT", "/api/wall/levels", {"levels": ws["levels"]})

# silencing a known false positive: on one device, then everywhere; still listed, never raised
def walls():
    return {a["signature"]: a for a in call("GET", "/api/wall/feed")[1]["alerts"] if a["kind"] == "ids"}


check("wall alert carries its rule number", walls().get("ET MALWARE Test Trojan Checkin", {}).get("sid") == 2027865)
check("silence: a bad device address is refused", call("POST", "/api/ids/silence", {"sid": 2027865, "device": "nope"})[0] == 422)
st, r = call("POST", "/api/ids/silence", {"sid": 2027865, "device": "192.0.2.99", "sig": "ET MALWARE Test Trojan Checkin"})
check("silence on another device: this one still raised", st == 200 and "ET MALWARE Test Trojan Checkin" in walls(), r)
call("POST", "/api/ids/silence", {"sid": 2027865, "device": "192.0.2.10", "sig": "ET MALWARE Test Trojan Checkin"})
check("silence on this device: not raised", "ET MALWARE Test Trojan Checkin" not in walls() and "GPL ATTACK_RESPONSE id check returned root" in walls())
a = [x for x in call("GET", "/api/ids/alerts")[1]["alerts"] if x["sid"] == 2027865]
check("silenced: still listed, marked", a and all(x["silenced"] for x in a), a[:1])
call("POST", "/api/ids/silence", {"sid": 2100498})
check("silence everywhere", "GPL ATTACK_RESPONSE id check returned root" not in walls())
check("silenced rules listed", len(call("GET", "/api/ids")[1]["silenced"]) == 3)
for sid, dev in ((2027865, "192.0.2.99"), (2027865, "192.0.2.10"), (2100498, None)):
    q = f"/api/ids/silence?sid={sid}" + (f"&device={dev}" if dev else "")
    check(f"undo {sid} {dev}", call("DELETE", q)[0] == 200)
check("undo: raised again", "ET MALWARE Test Trojan Checkin" in walls())
check("undo twice: not found", call("DELETE", "/api/ids/silence?sid=2100498")[0] == 404)

# trusted vulnerability scanner: its scans of the inside are listed but never raised; to the internet they still are
def eve2(t, sid, sig, src, dst, direction=None, flow=None):
    e = json.loads(eve(t, sid, sig, 1, src, dst))
    if direction:
        e["direction"] = direction
    if flow:
        e["flow"] = {"src_ip": flow[0], "dest_ip": flow[1], "pkts_toserver": 3}
    return json.dumps(e)


SC = "192.0.2.66"
check("scanner: a reason is needed", call("PUT", "/api/ids/scanners", {"ip": SC, "on": True, "reason": "scan"})[0] == 422)
check("scanner: a window must have a length", call("PUT", "/api/ids/scanners", {"ip": SC, "on": True, "reason": "weekly scan test",
      "windows": [{"from_day": 5, "from_time": "20:00", "to_day": 5, "to_time": "20:00"}]})[0] == 422)
check("scanner: times are HH:MM", call("PUT", "/api/ids/scanners", {"ip": SC, "on": True, "reason": "weekly scan test",
      "windows": [{"from_day": 5, "from_time": "8pm", "to_day": 0, "to_time": "05:00"}]})[0] == 422)
st, r = call("PUT", "/api/ids/scanners", {"ip": SC, "on": True, "reason": "weekly vulnerability scan"})
check("scanner: set (by address: no network card known), always on", st == 200 and r["scanner"]["ip"] == SC
      and r["scanner"]["active"] and r["scanner"]["window_text"] == "always", r)
st, r = call("GET", f"/api/devices/{SC}")
check("scanner: on the device page", st == 200 and (r.get("scanner") or {}).get("reason") == "weekly vulnerability scan", r.get("scanner"))
now2 = int(time.time()) + 20
with open(f"{tmp}/ids/eve.json", "a") as f:
    for line in (eve2(now2 - 5, 3000001, "ET SCAN Test Scanner Probe", SC, "192.0.2.20"),
                 eve2(now2 - 4, 3000002, "GPL Test Reply To Scanner", "192.0.2.20", SC, direction="to_client"),
                 eve2(now2 - 4, 3000005, "ET Test Flow Given", "192.0.2.21", SC, flow=(SC, "192.0.2.21")),
                 eve2(now2 - 3, 3000003, "ET SCAN Outbound Test", SC, "203.0.113.50"),
                 eve2(now2 - 2, 3000004, "ET Test Inbound To Scanner", "192.0.2.22", SC)):
        f.write(line + "\n")
w = walls()
check("scanner: its scans of inside addresses are not raised (replies too)", not {"ET SCAN Test Scanner Probe",
      "GPL Test Reply To Scanner", "ET Test Flow Given"} & set(w), list(w))
check("scanner: what it sends to the internet still is", "ET SCAN Outbound Test" in w, list(w))
check("scanner: what other devices start to it still is", "ET Test Inbound To Scanner" in w, list(w))
_, r = call("GET", "/api/ids/alerts")
tag = {a["sig"]: a.get("scanner") for a in r["alerts"] if a["sid"] >= 3000000}
check("scanner: still listed, marked", tag.get("ET SCAN Test Scanner Probe") == SC and tag.get("GPL Test Reply To Scanner") == SC
      and tag.get("ET Test Flow Given") == SC and not tag.get("ET SCAN Outbound Test") and not tag.get("ET Test Inbound To Scanner"), tag)
check("scanner: the line on the page", [(x["name"], x["quieted"], x["always"]) for x in r["scanners"]] == [(SC, 3, True)], r["scanners"])
_, r = call("GET", "/api/ids/alerts?scanner=false")
check("scanner: can be hidden", not any(a.get("scanner") for a in r["alerts"]) and r["scanners"][0]["quieted"] == 3)
lt = time.localtime(now2)
away = (lt.tm_wday + 3) % 7   # a window that is not now: its scans raise as usual
st, r = call("PUT", "/api/ids/scanners", {"ip": SC, "on": True, "reason": "only at the weekend scan", "windows": [
    {"from_day": away, "from_time": "00:00", "to_day": away, "to_time": "23:59"}]})
check("scanner: a time window", st == 200 and not r["scanner"]["active"] and len(call("GET", "/api/ids/scanners")[1]["scanners"]) == 1, r)
check("scanner: outside its window, its scans raise", "ET SCAN Test Scanner Probe" in walls())
check("scanner: turned off", call("PUT", "/api/ids/scanners", {"ip": SC, "on": False, "reason": "scanner retired now"})[0] == 200
      and call("GET", "/api/ids/scanners")[1]["scanners"] == [] and call("GET", f"/api/devices/{SC}")[1].get("scanner") is None)
log = open(f"{tmp}/logs/admin.jsonl").read()
check("scanner: changes in the admin log with the reason", '"action": "trusted scanner"' in log and "scanner retired now" in log)

# a whole reputation-list family on one device: every group number, inbound only; outbound and other devices still raised
with open(f"{tmp}/ids/eve.json", "a") as f:
    t0 = int(time.time())
    for line in (eve(t0, 2403381, "ET CINS Active Threat Intelligence Poor Reputation IP group 182", 2, "203.0.113.40", "192.0.2.20"),
                 eve(t0, 2403350, "ET CINS Active Threat Intelligence Poor Reputation IP group 151", 2, "203.0.113.41", "192.0.2.20"),
                 eve(t0, 2403350, "ET CINS Active Threat Intelligence Poor Reputation IP group 151", 2, "203.0.113.41", "192.0.2.21"),
                 eve(t0, 2400001, "ET DROP Spamhaus DROP Listed Traffic Inbound group 2", 2, "203.0.113.42", "192.0.2.20"),
                 eve(t0, 2400002, "ET DROP Spamhaus DROP Listed Traffic Outbound group 2", 2, "192.0.2.20", "203.0.113.42")):
        f.write(line + "\n")


def wall_keys():
    return {(a["device"], a["signature"]) for a in call("GET", "/api/wall/feed")[1]["alerts"] if a["kind"] == "ids"}


CINS = "ET CINS Active Threat Intelligence Poor Reputation IP"
check("family: three CINS groups raised", {("192.0.2.20", CINS + " group 182"), ("192.0.2.20", CINS + " group 151"),
                                          ("192.0.2.21", CINS + " group 151")} <= wall_keys(), wall_keys())
check("family: only for group rules", call("POST", "/api/ids/silence", {"sid": 2027865, "device": "192.0.2.10",
      "sig": "ET MALWARE Test Trojan Checkin", "family": True})[0] == 422)
check("family: needs a device", call("POST", "/api/ids/silence", {"sid": 2403381, "sig": CINS + " group 182", "family": True})[0] == 422)
st, r = call("POST", "/api/ids/silence", {"sid": 2403381, "device": "192.0.2.20", "sig": CINS + " group 182", "family": True})
check("family silenced", st == 200 and {"family": CINS, "device": "192.0.2.20"}.items() <= r["silenced"][-1].items(), r)
call("POST", "/api/ids/silence", {"sid": 2400001, "device": "192.0.2.20", "sig": "ET DROP Spamhaus DROP Listed Traffic Inbound group 2", "family": True})
k = wall_keys()
check("family: every group off on that device", not any(d == "192.0.2.20" and s.startswith(CINS) for d, s in k), k)
check("family: other devices still raised", ("192.0.2.21", CINS + " group 151") in k, k)
check("family: inbound off, outbound still raised", ("192.0.2.20", "ET DROP Spamhaus DROP Listed Traffic Outbound group 2") in k
      and ("192.0.2.20", "ET DROP Spamhaus DROP Listed Traffic Inbound group 2") not in k, k)
a = [x for x in call("GET", "/api/ids/alerts")[1]["alerts"] if x["sid"] == 2403350]
check("family: still listed, marked on that device only", {x["device"]: x["silenced"] for x in a} == {"192.0.2.20": True, "192.0.2.21": False}
      and a[0]["family"] == CINS, a)
check("family: listed with the firewall addresses", "firewall" in call("GET", "/api/ids/silence")[1])
check("family undo", call("DELETE", "/api/ids/silence?family=" + urllib.parse.quote(CINS) + "&device=192.0.2.20")[0] == 200
      and ("192.0.2.20", CINS + " group 182") in wall_keys())
check("undo needs a rule or a family", call("DELETE", "/api/ids/silence?device=192.0.2.20")[0] == 422)
call("DELETE", "/api/ids/silence?family=" + urllib.parse.quote("ET DROP Spamhaus DROP Listed Traffic Inbound") + "&device=192.0.2.20")

# every IP-reputation rule on one device (an exposed VPN endpoint), with the guards: a more severe hit, the device
# opening the connection, or a listed address that really connected (Suricata's connection record) still alerts
DEV = "192.0.2.60"
ts0 = int(time.time())


def flow_record(src, dst, back, t, alerted=True):
    """A connection record as Suricata sends it to the web UI's socket (compact JSON, one datagram)."""
    import socket
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(t))
    rec = {"timestamp": ts, "flow_id": 7, "event_type": "flow", "src_ip": src, "src_port": 40001, "dest_ip": dst,
           "dest_port": 500, "proto": "UDP", "app_proto": "failed",
           "flow": {"pkts_toserver": back + 1, "pkts_toclient": back, "bytes_toserver": 300, "bytes_toclient": 400,
                    "start": ts, "end": ts, "age": 1, "state": "established", "reason": "timeout", "alerted": alerted}}
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.sendto(json.dumps(rec, separators=(",", ":")).encode(), f"{tmp}/ids-flow.sock")
    s.close()


with open(f"{tmp}/ids/eve.json", "a") as f:
    for line in (eve(ts0, 2403429, CINS + " group 129", 2, "203.0.113.50", DEV, "Misc Attack"),   # a scanner, failed
                 eve(ts0, 2403500, CINS + " group 200", 2, "203.0.113.51", DEV, "Misc Attack"),   # got through
                 eve(ts0, 2500005, "ET COMPROMISED Known Compromised or Hostile Host Traffic group 5", 1, "203.0.113.52", DEV,
                     "Misc Attack"),                                                                  # more severe
                 eve(ts0, 2403508, CINS + " group 208", 2, DEV, "203.0.113.53", "Misc Attack"),     # the device called out
                 eve(ts0, 2010935, "ET SCAN Suspicious inbound to MSSQL port 1433", 2, "203.0.113.54", DEV,
                     "Potentially Bad Traffic"),
                 eve(ts0, 2025100, "ET EXPLOIT Test IKE Overflow Attempt", 2, "203.0.113.55", DEV, "Attempted Administrator Privilege Gain"),
                 eve(ts0, 2404300, "ET CNC Feodo Tracker Reported CnC Server group 1", 2, "203.0.113.56", DEV,
                     "A Network Trojan was detected")):
        f.write(line + "\n")
for _ in range(50):   # the server's reader thread binds the socket at start
    if os.path.exists(f"{tmp}/ids-flow.sock"):
        break
    time.sleep(0.1)
flow_record("203.0.113.50", DEV, 1, ts0)   # answered once: a scanner
flow_record("203.0.113.51", DEV, 4, ts0)   # answered 4 times: it got further
time.sleep(0.5)


def on_wall():
    return {a["signature"]: a for a in call("GET", "/api/wall/feed")[1]["alerts"] if a["kind"] == "ids" and a["device"] == DEV}


check("reputation: not for a scan rule", call("POST", "/api/ids/silence", {"sid": 2010935, "device": DEV,
      "sig": "ET SCAN Suspicious inbound to MSSQL port 1433", "reputation": True})[0] == 422)
check("reputation: not for a command-server list", call("POST", "/api/ids/silence", {"sid": 2404300, "device": DEV,
      "sig": "ET CNC Feodo Tracker Reported CnC Server group 1", "reputation": True})[0] == 422)
check("reputation: needs a device", call("POST", "/api/ids/silence", {"sid": 2403429, "sig": CINS + " group 129",
      "reputation": True, "sev": 2})[0] == 422)
st, r = call("POST", "/api/ids/silence", {"sid": 2403429, "device": DEV, "sig": CINS + " group 129", "reputation": True, "sev": 2})
check("reputation: silenced on the device, Medium remembered", st == 200 and {"reputation": True, "device": DEV, "sev": 2}.items()
      <= r["silenced"][-1].items(), r)
w = on_wall()
check("reputation: a new CINS group that failed raises nothing", CINS + " group 129" not in w, sorted(w))
check("reputation: a listed address that really connected still alerts", CINS + " group 200" in w
      and "answered" in (w[CINS + " group 200"].get("escalated") or ""), w.get(CINS + " group 200"))
check("reputation: a more severe hit still alerts", "ET COMPROMISED Known Compromised or Hostile Host Traffic group 5" in w
      and "severe" in w["ET COMPROMISED Known Compromised or Hostile Host Traffic group 5"].get("escalated", ""))
check("reputation: the device opening the connection still alerts", CINS + " group 208" in w, sorted(w))
check("reputation: scan, exploit and command-server rules alert as normal", {"ET SCAN Suspicious inbound to MSSQL port 1433",
      "ET EXPLOIT Test IKE Overflow Attempt", "ET CNC Feodo Tracker Reported CnC Server group 1"} <= set(w), sorted(w))
rows = {x["sig"]: x for x in call("GET", "/api/ids/alerts?device=" + DEV)[1]["alerts"]}
check("reputation: still listed on the Intrusions page, marked", rows.get(CINS + " group 129", {}).get("silenced") is True
      and rows.get(CINS + " group 200", {}).get("silenced") is False and rows[CINS + " group 200"].get("escalated"), rows.get(CINS + " group 129"))
from_email = [a for a in call("GET", "/api/wall/feed")[1]["alerts"] if a.get("signature") == CINS + " group 200"]
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb.alerts import describe  # noqa: E402
check("reputation: the alert text says why it got through", from_email and "alerted anyway" in describe(from_email[0]),
      from_email and describe(from_email[0]))
check("reputation: in Silenced rules", any(x.get("reputation") and x["device"] == DEV for x in call("GET", "/api/ids/silence")[1]["silenced"]))
check("reputation: undo needs the device only", call("DELETE", "/api/ids/silence?reputation=1")[0] == 422)
check("reputation: undo", call("DELETE", "/api/ids/silence?reputation=1&device=" + DEV)[0] == 200 and CINS + " group 129" in on_wall())
log = open(f"{tmp}/logs/admin.jsonl").read()
check("reputation: silence and undo in the admin log", '"reputation": true, "sev": 2, "device": "192.0.2.60"' in log
      and '"what": "unsilence", "reputation": true' in log, log[-400:])

# a row keeps every outside address, newest shown (the first one may be blocked by now); Handled reopens on a new hit
RCE = "ET WEB_SPECIFIC_APPS Test Unauthenticated Remote Code Execution"
time.sleep(5)   # newer than any "mark all handled" earlier
with open(f"{tmp}/ids/eve.json", "a") as f:
    t0 = int(time.time()) - 4
    for i, src in enumerate(("198.51.100.66", "198.51.100.66", "198.51.100.51", "203.0.113.77")):
        f.write(eve(t0 + i, 2071908, RCE, 1, src, "192.0.2.30", "Attempted Administrator Privilege Gain") + "\n")


def row():
    return next((a for a in call("GET", "/api/wall/feed")[1]["alerts"] if a.get("signature") == RCE), None)


r = row()
check("row: the newest outside address", r and r["other"] == "203.0.113.77" and r["count"] == 4,
      r or [(a["kind"], a.get("signature")) for a in call("GET", "/api/wall/feed")[1]["alerts"]])
check("row: every address, newest first", r and [x["ip"] for x in r["others"]] == ["203.0.113.77", "198.51.100.51", "198.51.100.66"]
      and r["others_total"] == 3 and r["others"][2]["count"] == 2, r and r.get("others"))
check("row: two in one /24", r and r["others_nets"] == [{"net": "198.51.100.0/24", "count": 2}], r and r.get("others_nets"))
call("POST", "/api/wall/handled", {"id": r and r["id"]})
check("handled: gone", row() is None)
time.sleep(1.1)
with open(f"{tmp}/ids/eve.json", "a") as f:
    f.write(eve(int(time.time()) + 1, 2071908, RCE, 1, "198.51.100.52", "192.0.2.30") + "\n")
r = row()
check("handled: a new hit reopens it, from the new address", r and r["other"] == "198.51.100.52" and r["others_total"] == 4, r)
check("handled: the new address marked", r and r["others_new"] == 1 and r["others"][0]["new"] and not r["others"][1]["new"], r and r.get("others"))
os.environ.setdefault("WSA_STATE_DIR", f"{tmp}/x-state")
os.environ.setdefault("WSA_LOG_DIR", f"{tmp}/x-log")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wsaweb import alerts as AL  # noqa: E402
check("email text names the others", "198.51.100.52 and 3 other addresses, 3 in 198.51.100.0/24; 1 new since marked handled"
      in AL.describe(r), AL.describe(r))
tr = next(x for x in call("GET", "/api/ids/alerts")[1]["top_rules"] if x["sid"] == 2071908)
check("top rules count the addresses", tr["addresses"] == 4, tr)

# keeping up: Suricata's stats once a minute (packets seen, packets the kernel dropped because it fell behind)
def stats(drops_per_min, minutes=60, packets_per_min=5000):
    now = time.time()
    with open(f"{tmp}/ids/stats.json", "w") as f:
        for i in range(minutes):
            ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(now - (minutes - 1 - i) * 60))
            f.write(json.dumps({"timestamp": ts, "event_type": "stats", "stats": {"uptime": i * 60, "capture": {
                "kernel_packets": packets_per_min * (i + 1), "kernel_packets_delta": packets_per_min,
                "kernel_drops": drops_per_min * (i + 1), "kernel_drops_delta": drops_per_min}}}) + "\n")


check("no figures yet", call("GET", "/api/ids")[1]["capture"] is None)
stats(0)
c = call("GET", "/api/ids")[1]["capture"]
check("keeping up: nothing missed", c == {"packets": 300000, "drops": 0, "minutes": 60, "pct": 0.0}, c)
_, w = call("GET", "/api/wall/feed")
check("keeping up: no wall warning", not any(a["kind"] == "ids_drops" for a in w["alerts"]))
stats(500)
c = call("GET", "/api/ids")[1]["capture"]
check("falling behind: share missed", c["drops"] == 30000 and c["pct"] == 9.1, c)
_, w = call("GET", "/api/wall/feed")
check("falling behind: wall warning", any(a["kind"] == "ids_drops" and a["level"] == "warning" and a["pct"] == 9.1
                                          for a in w["alerts"]), w["alerts"][:3])
os.unlink(f"{tmp}/ids/stats.json")

sysd = json.load(open(f"{tmp}/systemctl.json"))
sysd["active"]["wsa-ids.service"] = False
json.dump(sysd, open(f"{tmp}/systemctl.json", "w"))
_, w = call("GET", "/api/wall/feed")
check("wall: turned on but not running is a critical box alert",
      any(a["kind"] == "service" and a["service"] == "Intrusion detection" for a in w["alerts"]))

check("update rules", call("POST", "/api/ids/update")[0] == 200)
st, s = call("PUT", "/api/ids", {"enabled": False, "home": ["192.0.2.0/24"]})
check("turn off", st == 200 and not s["enabled"] and s["state"] == "inactive", s)
check("update needs it on", call("POST", "/api/ids/update")[0] == 409)
_, w = call("GET", "/api/wall/feed")
check("off: no box alert", not any(a.get("service") == "Intrusion detection" for a in w["alerts"]))
check("changes in the admin log", '"action": "ids"' in open(f"{tmp}/logs/admin.jsonl").read())

sys.exit(1 if fails else 0)
