#!/usr/bin/env python3
"""Devices API test against a running dev server with sample logs (see tests/test_webui.sh). Usage: test_devices.py URL"""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb.activity import Event  # noqa: E402
from wsaweb.devices import site_of, timeline  # noqa: E402

base = sys.argv[1]
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                     urllib.request.ProxyHandler({}))
fails = 0


def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with opener.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


# pure functions
check("site_of", [site_of(h) for h in ("www.bbc.co.uk", "a.b.example.com", "example.com", "en.wikipedia.org")]
      == ["bbc.co.uk", "example.com", "example.com", "wikipedia.org"])
ev = lambda t, site, kind="dns", action="pass", **kw: Event(t, kind, "192.0.2.9", site, action, kw.get("cat"),  # noqa: E731
                                                            "Everyone", None, None, kw.get("up", 0), kw.get("down", 0),
                                                            kw.get("secs", 0))
tl = timeline([ev(1000, "www.example.com"), ev(1010, "cdn.example.com"), ev(1300, "www.example.com", "end", "end",
               down=5000, secs=290), ev(1020, "casino.example", action="block", cat="gambling"),
               ev(5000, "www.example.com")])
check("timeline joins a site's hosts into one visit and splits after a gap",
      [(v["site"], v["lookups"], v["bytes"]) for v in tl]
      == [("example.com", 1, 0), ("casino.example", 1, 0), ("example.com", 2, 5000)], tl)
tl2 = timeline([ev(1000, "en.wikipedia.org"), ev(1700, "en.wikipedia.org"),
                ev(2800, "en.wikipedia.org", "end", "end", down=10, secs=1800)])
check("a long connection joins the visits it spans", len(tl2) == 1 and tl2[0]["start"] == 1000, tl2)
check("timeline marks blocked visits", tl[1]["blocked"] == 1 and tl[1]["category"] == "gambling")
check("...as really stopped", tl[1]["stop"] == "block", tl[1])
tl3 = timeline([ev(1000, "poker.example", action="audit", cat="gambling")])
check("Audit only: marked as only logged (Would block), not stopped", tl3[0]["stop"] == "audit", tl3)
tl4 = timeline([ev(1000, "poker.example", action="audit", cat="gambling"), ev(1005, "poker.example", action="block", cat="gambling")])
check("...a real block in the same visit wins", tl4[0]["stop"] == "block", tl4)
many = [ev(10000 + i * 1000, f"s{i}.example") for i in range(250)]
p1, p2 = timeline(many, 100), timeline(many, 100, 100, many[-1].t)
from wsaweb.devices import _timeline_page  # noqa: E402
check("timeline says how many pages", _timeline_page(many, 0, 0)["timeline_pages"] == 3
      and _timeline_page(many[:5], 0, 0)["timeline_pages"] == 1 and _timeline_page([], 0, 0)["timeline_pages"] == 1)
check("timeline pages: newest first, the next page goes on where the first stopped",
      p1[0]["site"] == "s249.example" and p1[-1]["site"] == "s150.example" and p2[0]["site"] == "s149.example", (p1[-1], p2[0]))
later = many + [ev(10000 + 300 * 1000, "new.example")]
check("...and a visit after the first page was seen does not shift page two",
      timeline(later, 100, 100, many[-1].t)[0]["site"] == "s149.example")

# what the device detector learned (its state file; the server reads it on each request when it changes)
sense_path = os.environ["WSA_SENSE_STATE"]
with open(sense_path, "w") as f:
    json.dump({"version": 1, "devices": {"00:00:5e:00:53:10": {
        "mac": "00:00:5e:00:53:10", "first": 1, "last": 2, "ips": {"192.0.2.10": 2}, "private_mac": False,
        "names": {"ACCT-PC-07": ["DHCP", "NetBIOS"]}, "maker": "Example Maker Inc.", "os": "Windows",
        "kind": "Computer", "dhcp_vendor": "MSFT 5.0"}}}, f)

call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, devs = call("GET", "/api/devices?hours=24")
check("device list", st == 200 and len(devs) >= 5 and all("lookups" in d for d in devs), (st, devs[:1]))
ip = devs[0]["ip"]
st, r = call("PUT", f"/api/devices/{ip}", {"name": "  Front   desk PC "})
check("name a device", st == 200 and r["name"] == "Front desk PC", r)
st, names = call("GET", "/api/devices/names")
check("names list", names["names"].get(ip) == "Front desk PC", names)
check("detected name", names["auto"].get("192.0.2.10") == "ACCT-PC-07", names["auto"])
st, devs = call("GET", "/api/devices?hours=24")
pc = next(d for d in devs if d["ip"] == "192.0.2.10")
check("device list has what the detector learned", pc["mac"] == "00:00:5e:00:53:10" and pc["kind"] == "Computer"
      and pc["auto_name"] == "ACCT-PC-07", pc)
# filter by last seen: the detector record (last seen long ago) of a device with no recent activity
with open(sense_path) as f:
    sense = json.load(f)
sense["devices"]["00:00:5e:00:53:77"] = {"mac": "00:00:5e:00:53:77", "first": 1, "last": int(time.time()) - 100 * 86400,
                                         "ips": {"192.0.2.177": 1}, "names": {"OLD-PC": ["DHCP"]}, "private_mac": False}
with open(sense_path, "w") as f:
    json.dump(sense, f)
os.utime(sense_path, (time.time() + 2, time.time() + 2))
_, recent = call("GET", "/api/devices?hours=168&within=7")
_, gone = call("GET", "/api/devices?hours=168&away=90")
_, everything = call("GET", "/api/devices?hours=168")
check("filter: seen recently / not seen for 90 days / all",
      "192.0.2.177" not in [x["ip"] for x in recent] and [x["ip"] for x in gone] == ["192.0.2.177"]
      and "192.0.2.177" in [x["ip"] for x in everything], (len(recent), gone))
st, d = call("GET", "/api/devices/192.0.2.10?hours=24")
check("device page has the detector record", d["about"]["dhcp_vendor"] == "MSFT 5.0", d.get("about"))
# a name given to a device the detector knows follows its MAC address to a new IP address
call("PUT", "/api/devices/192.0.2.10", {"name": "Accounting PC"})
with open(sense_path) as f:
    sense = json.load(f)
sense["devices"]["00:00:5e:00:53:10"]["ips"] = {"192.0.2.99": 3}
with open(sense_path + ".tmp", "w") as f:
    json.dump(sense, f)
os.utime(sense_path + ".tmp", (time.time() + 5, time.time() + 5))
os.replace(sense_path + ".tmp", sense_path)
st, names = call("GET", "/api/devices/names")
check("name follows the MAC to its new address", names["names"].get("192.0.2.99") == "Accounting PC"
      and "192.0.2.10" not in names["names"], names["names"])
st, r = call("PUT", "/api/devices/not-an-ip", {"name": "x"})
check("bad address refused", st == 422, (st, r))
st, d = call("GET", f"/api/devices/{ip}?hours=24")
check("device detail", st == 200 and d["name"] == "Front desk PC" and d["lookups"] > 0 and d["timeline"]
      and len(d["hours"]) in (24, 25), (st, {k: d.get(k) for k in ("name", "lookups")}))
st, d7 = call("GET", f"/api/devices/{ip}?hours=168")
check("7-day view in 6-hour steps", d7["bucket_secs"] == 6 * 3600, d7.get("bucket_secs"))
st, r = call("PUT", f"/api/devices/{ip}", {"name": ""})
check("remove a name", st == 200 and ip not in call("GET", "/api/devices/names")[1]["names"])

# "Identify new devices": merged answers, the switch, and "Identify again"
from wsaweb.devices import merge_identified  # noqa: E402
m = merge_identified({"mac": "00:00:5e:00:53:10", "names": {"desktop": ["DHCP"]}, "kind": None, "os": None},
                     {"t": 5, "found": True, "netbios": {"name": "ACCT-PC-07", "domain": "CORP"},
                      "smb": {"os": "Windows 11", "version": "10.0.22631", "computer": "ACCT-PC-07", "dns_domain": "corp.example",
                              "dns_name": "acct-pc-07.corp.example"}, "dns": {"name": "acct-pc-07.corp.example"}})
check("identified: names, Windows version, domain", m["names"]["ACCT-PC-07"] == ["NetBIOS", "SMB"] and m["os"] == "Windows 11"
      and m["kind"] == "Computer" and m["identified"]["domain"] == "corp.example" and "acct-pc-07" in m["names"]
      and m["identified"]["answered"] == ["dns", "netbios", "smb"], m)
p = merge_identified({"names": {}}, {"found": True, "snmp": {"descr": "HP ETHERNET MULTI-ENVIRONMENT,JETDIRECT", "name": "NPI1"}})
check("identified: printer from SNMP", p["kind"] == "Printer" and "NPI1" in p["names"], p)
st, r = call("GET", "/api/devices/identify/settings")
check("identify is off by default", st == 200 and r["enabled"] is False, r)
st, r = call("PUT", "/api/devices/identify/settings", {"enabled": True})
with open(os.environ["WSA_IDENTIFY_CONF"]) as f:
    check("turn identify on", st == 200 and "enabled=yes" in f.read(), r)
call("PUT", "/api/devices/identify/settings", {"enabled": False})
st, r = call("POST", "/api/devices/192.0.2.99/identify")
with open(os.environ["WSA_IDENTIFY_AGAIN"]) as f:
    check("identify again", st == 200 and r["mac"] == "00:00:5e:00:53:10" and "00:00:5e:00:53:10" in f.read(), (st, r))
st, r = call("POST", "/api/devices/192.0.2.250/identify")
check("identify again needs a known device", st == 404, st)
with open(os.path.join(os.path.dirname(sense_path), "identify.json"), "w") as f:
    json.dump({"devices": {"00:00:5e:00:53:10": {"t": 5, "found": True, "smb": {"os": "Windows 11", "computer": "ACCT-PC-07"}}}}, f)
st, d = call("GET", "/api/devices/192.0.2.99?hours=24")
check("device page shows what identification learned", d["about"]["identified"]["os"] == "Windows 11"
      and "ACCT-PC-07" in d["about"]["names"], d["about"])
sys.exit(1 if fails else 0)
