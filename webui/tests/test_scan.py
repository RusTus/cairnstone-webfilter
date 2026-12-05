#!/usr/bin/env python3
"""Virus scanning: turning it on and off (ClamAV's services, the filter's settings file), the memory check, clamd's
version, files caught in the log, the wall alert, the "not running" alert. Against a running dev server (see
tests/test_webui.sh). Usage: test_scan.py URL TMP"""
import http.cookiejar
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request

base, tmp = sys.argv[1], sys.argv[2]
CONF, SOCK = os.path.join(tmp, "scan.json"), os.path.join(tmp, "clamd.sock")
os.environ.update({"WSA_SCAN_CONF": CONF, "WSA_CLAMD_SOCKET": SOCK})
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb import scan  # noqa: E402
from wsaweb.activity import parse_line  # noqa: E402
from wsaweb.alerts import describe  # noqa: E402
from wsaweb.wall import DEFAULT_LEVELS, event_kind  # noqa: E402

op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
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


def units():
    with open(os.path.join(tmp, "systemctl.json")) as f:
        return json.load(f)["enabled"]


# the log line and the alert
e = parse_line("conn", json.dumps({"t": 5, "client": "192.0.2.9", "port": 443, "proto": "https", "sni": "x.example",
                                   "action": "block", "category": "virus", "file": "invoice.zip",
                                   "virus": "Win.Trojan.Example-1"}))
check("log line keeps the virus", e is not None and e.virus == "Win.Trojan.Example-1" and e.file == "invoice.zip")
check("virus alert is critical", event_kind(e, DEFAULT_LEVELS) == ("virus", "critical"))
text = describe({"kind": "virus", "device": "192.0.2.9", "name": "PC-9", "site": "x.example", "files": ["invoice.zip"],
                 "viruses": ["Win.Trojan.Example-1"], "count": 1})
check("alert text", text == "Virus blocked (Win.Trojan.Example-1): PC-9 (192.0.2.9) → invoice.zip from x.example", text)

check("needs sign-in", call("GET", "/api/scan")[0] == 401)
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
check("try again: only when on", call("POST", "/api/scan/retry")[0] == 409)
st, d = call("GET", "/api/scan")
check("off by default", st == 200 and d["enabled"] is False and d["running"] is False and d["max_mb"] == 25, (st, d))

mem = os.path.join(tmp, "meminfo")
with open(mem, "w") as f:
    f.write("MemTotal:        1000000 kB\nMemFree:          100000 kB\nMemAvailable:     400000 kB\n")
st, d = call("PUT", "/api/scan", {"enabled": True})
check("little memory: asks first", st == 409 and "GB of memory" in d["detail"] and not os.path.exists(CONF), (st, d))
os.unlink(mem)


# a stand-in clamd that answers VERSION
def clamd():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(SOCK)
    s.listen(5)
    while True:
        c, _ = s.accept()
        if c.recv(64).startswith(b"zVERSION"):
            c.sendall(b"ClamAV 1.4.3/27480/Tue Dec  2 08:23:45 2026\0")
        c.close()


st, d = call("PUT", "/api/scan", {"enabled": True})
check("turned on: settings file for the filter", st == 200 and json.load(open(CONF)) == {"on": True, "max_mb": 25}, (st, d))
u = units()
check("ClamAV's updater and the start-when-ready unit on", u.get("clamav-freshclam.service") and u.get("wsa-scan.path")
      and u.get("clamav-daemon.service"), u)
check("not running yet (no scanner answering)", d["enabled"] and not d["running"], d)
check("not running: says which part of the database is missing", d["missing"] == ["main", "daily"] and d["log"] == [], d)
os.makedirs(os.path.join(tmp, "clamav"), exist_ok=True)
open(os.path.join(tmp, "clamav", "daily.cld"), "wb").write(b"x" * 10)
with open(os.path.join(tmp, "freshclam.log"), "w") as f:
    f.write("--------------------------------------\nWed Dec  4 10:00:00 2026 -> daily.cld updated\n"
            "Wed Dec  4 10:00:05 2026 -> ^Can't download main.cvd from https://database.clamav.net/main.cvd\n")
_, d = call("GET", "/api/scan")
check("not running: main missing, freshclam's last lines", d["missing"] == ["main"] and len(d["log"]) == 2
      and "main.cvd" in d["log"][-1], d)
st, d = call("POST", "/api/scan/retry")
check("try again", st == 200 and "clamav-freshclam.service" in json.load(open(os.path.join(tmp, "systemctl.json")))["active"], (st, d))
check("no 'not running' alert while it starts", scan.box_alert(int(time.time())) == [])
old = time.time() - 3600
os.utime(CONF, (old, old))
al = scan.box_alert(int(time.time()))
check("'not running' alert after a while", len(al) == 1 and al[0]["service"] == "Virus scanning" and al[0]["level"] == "critical", al)
threading.Thread(target=clamd, daemon=True).start()
time.sleep(0.2)
st, d = call("GET", "/api/scan")
check("running: engine and database version", d["running"] and d["version"]["engine"] == "1.4.3"
      and d["version"]["database"] == "27480" and d["version"]["database_date"], d.get("version"))
check("no alert while it answers", scan.box_alert(int(time.time())) == [])

# a file caught, in the log: on the page and the wall
with open(os.path.join(tmp, "logs", "flows.jsonl"), "a") as f:
    f.write(json.dumps({"t": int(time.time()), "client": "192.0.2.77", "server": "198.51.100.7", "port": 443,
                        "proto": "https", "sni": "files.example", "alpn": [], "ech": False, "group": "Everyone",
                        "action": "block", "category": "virus", "file": "eicar.txt", "virus": "Eicar-Test-Signature"}) + "\n")
time.sleep(1.2)
st, d = call("GET", "/api/scan")
check("files caught listed", any(r["file"] == "eicar.txt" and r["virus"] == "Eicar-Test-Signature" for r in d["recent"]),
      d.get("recent"))
st, feed = call("GET", "/api/wall/feed")
check("wall alert", any(a["kind"] == "virus" and "Eicar-Test-Signature" in (a.get("viruses") or []) for a in feed["alerts"]),
      [a["kind"] for a in feed.get("alerts", [])])

st, d = call("PUT", "/api/scan", {"enabled": False})
u = units()
check("turned off: settings file and services", st == 200 and json.load(open(CONF))["on"] is False
      and not u.get("clamav-freshclam.service") and not u.get("clamav-daemon.service") and not u.get("wsa-scan.path"), u)
check("no alert when off", scan.box_alert(int(time.time())) == [])
st, log = call("GET", "/api/adminlog")
check("in the admin log", any(x.get("action") == "virus-scanning" for x in log.get("rows", [])), str(log)[:300])
sys.exit(1 if fails else 0)
