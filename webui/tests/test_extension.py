#!/usr/bin/env python3
"""Settings, Browser extension: the box builds and signs a CRX3 with its own key and address, offers it to browsers,
takes their reports with the right key only, and shows them. Against a running dev server (tests/test_webui.sh).
Usage: test_extension.py URL TMP"""
import http.cookiejar
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

base, tmp = sys.argv[1:3]
fails = 0


def session():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                       urllib.request.ProxyHandler({}))


plain = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call(op, method, path, body=None, headers=None, raw=False):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-WSA": "1", "Content-Type": "application/json", **(headers or {})})
    try:
        with op.open(req) as r:
            data = r.read()
            return r.status, data if raw else json.loads(data)
    except urllib.error.HTTPError as e:
        data = e.read()
        try:
            return e.code, data if raw else json.loads(data)
        except ValueError:
            return e.code, data


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def fields(b):
    """A protobuf message's length-delimited fields: [(number, bytes)]."""
    out, i = [], 0
    while i < len(b):
        key = shift = 0
        while True:
            c = b[i]; i += 1; key |= (c & 0x7F) << shift; shift += 7
            if not c & 0x80:
                break
        n = shift = 0
        while True:
            c = b[i]; i += 1; n |= (c & 0x7F) << shift; shift += 7
            if not c & 0x80:
                break
        out.append((key >> 3, b[i:i + n])); i += n
    return out


ad = session()
call(ad, "POST", "/api/auth/login", {"username": "admin", "password": "admin"})
hd = session()
call(hd, "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
check("help desk cannot see the settings", call(hd, "GET", "/api/ext")[0] == 403)
st, x = call(ad, "GET", "/api/ext")
check("off by default", st == 200 and x["enabled"] is False and x["devices"] == [], (st, x))
check("nothing offered while off", call(plain, "GET", "/ext/update.xml", raw=True)[0] == 404)
st, r = call(ad, "PUT", "/api/ext/settings", {"enabled": True, "box": "http://filter.example.org"})
check("the address must be https", st == 422, (st, r))
BOX = "https://filter.example.org:8443"
st, x = call(ad, "PUT", "/api/ext/settings", {"enabled": True, "box": BOX})
eid = x.get("id", "")
check("on: an id of its own, version 1.0.1, a key for reports",
      st == 200 and len(eid) == 32 and set(eid) <= set("abcdefghijklmnop") and x["version"] == "1.0.1" and len(x["token"]) > 20, (st, x))
check("the box's key is kept private", oct(os.stat(f"{tmp}/state/extension.pem").st_mode & 0o777) == "0o600")

st, xml = call(plain, "GET", "/ext/update.xml", raw=True)
xml = xml.decode()
check("update manifest: id, version, where to download", st == 200 and f"appid='{eid}'" in xml and "version='1.0.1'" in xml
      and f"codebase='{BOX}/ext/filter.crx'" in xml, xml)
st, crx = call(plain, "GET", "/ext/filter.crx", raw=True)
magic, ver, hlen = crx[:4], *struct.unpack("<II", crx[4:12])
header, zipped = crx[12:12 + hlen], crx[12 + hlen:]
hf = fields(header)
proof = dict(fields(next(v for n, v in hf if n == 2)))
signed = next(v for n, v in hf if n == 10000)
der, sig = proof[1], proof[2]
import hashlib  # noqa: E402
check("a CRX version 3 whose id is the key's", st == 200 and magic == b"Cr24" and ver == 3
      and dict(fields(signed))[1] == hashlib.sha256(der).digest()[:16]
      and "".join("abcdefghijklmnop"[int(c, 16)] for c in hashlib.sha256(der).hexdigest()[:32]) == eid, (magic, ver))
with tempfile.TemporaryDirectory() as d:
    open(f"{d}/k.der", "wb").write(der)
    open(f"{d}/sig", "wb").write(sig)
    open(f"{d}/data", "wb").write(b"CRX3 SignedData\x00" + struct.pack("<I", len(signed)) + signed + zipped)
    v = subprocess.run(["openssl", "dgst", "-sha256", "-keyform", "DER", "-verify", f"{d}/k.der", "-signature", f"{d}/sig",
                        f"{d}/data"], capture_output=True, text=True)
check("signed by the box's key", v.returncode == 0 and "Verified OK" in v.stdout, v.stdout + v.stderr)
z = zipfile.ZipFile(io.BytesIO(zipped))
man = json.loads(z.read("manifest.json"))
bg = z.read("background.js").decode()
check("built for this box: its address, the version", man["host_permissions"] == [BOX + "/*"] and man["version"] == "1.0.1"
      and f"const BOX = '{BOX}';" in bg and "icons/128.png" in z.namelist() and "schema.json" in z.namelist(), man)
_, x = call(ad, "GET", "/api/ext")
check("not rebuilt when nothing changed", x["version"] == "1.0.1", x.get("version"))
_, x = call(ad, "PUT", "/api/ext/settings", {"enabled": True, "box": BOX.replace("8443", "9443")})
check("a new address: a new version, the same id", x["version"] == "1.0.2" and x["id"] == eid, x)
_, x = call(ad, "PUT", "/api/ext/settings", {"enabled": True, "box": BOX})
token = x["token"]

st, reg = call(ad, "GET", "/api/ext/policy.reg?browser=both", raw=True)
reg = reg.decode("utf-16")
check("Group Policy file: Chrome and Edge, force-installed, with the key", st == 200
      and r"Policies\Google\Chrome\ExtensionInstallForcelist" in reg and r"Policies\Microsoft\Edge\ExtensionInstallForcelist" in reg
      and f"{eid};{BOX}/ext/update.xml" in reg and f'"token"="{token}"' in reg, reg[:300])
check("...searches on, the browsers' own DNS over HTTPS off, private windows left alone (by default)",
      '"send_searches"=dword:00000001' in reg and reg.count('"DnsOverHttpsMode"="off"') == 2 and '"EncryptedClientHelloEnabled"=dword:00000000' in reg
      and "IncognitoModeAvailability" not in reg, reg)
check("...and how to add the user and computer names (Group Policy preferences)", "%ComputerName%" in reg and "%LogonUser%" in reg
      and rf"HKEY_CURRENT_USER\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\{eid}\policy  user" in reg, reg[-600:])
_, x = call(ad, "PUT", "/api/ext/settings", {"enabled": True, "box": BOX, "send_searches": False, "doh_off": False, "private_off": True})
reg2 = call(ad, "GET", "/api/ext/policy.reg?browser=both", raw=True)[1].decode("utf-16")
check("the ticks change the file", x["send_searches"] is False and x["private_off"] is True and '"send_searches"=dword:00000000' in reg2
      and "DnsOverHttpsMode" not in reg2 and '"IncognitoModeAvailability"=dword:00000001' in reg2 and '"InPrivateModeAvailability"=dword:00000001' in reg2, reg2)
call(ad, "PUT", "/api/ext/settings", {"enabled": True, "box": BOX})

now = int(time.time())
evs = [{"k": "nav", "t": now - 300, "url": "https://docs.example.com/report", "title": "Quarterly report", "how": "link", "q": []},
       {"k": "nav", "t": now - 290, "url": "https://docs.example.com/report2", "title": "", "how": "link", "q": ["client_redirect"]},
       {"k": "nav", "t": now - 200, "url": "https://news.example.net/", "title": "News", "how": "typed", "q": []},
       {"k": "active", "t": now - 300, "secs": 100, "url": "https://docs.example.com/report"},
       {"k": "active", "t": now - 200, "secs": 40, "url": "https://news.example.net/"},
       {"k": "nav", "t": now - 30 * 86400, "url": "https://old.example/", "how": "typed"},
       {"k": "nav", "t": now, "url": "file:///C:/secret.txt", "how": "typed"},
       {"k": "keys", "t": now, "url": "https://x.example/"},
       {"k": "search", "t": now - 100, "url": "https://www.bing.com/search", "search": "  quarterly\nreport  template "},
       {"k": "search", "t": now - 95, "url": "https://www.bing.com/search", "search": "quarterly report template"},
       {"k": "search", "t": now - 90, "url": "https://www.bing.com/search", "search": "how to make a bomb"},
       {"k": "search", "t": now - 80, "url": "https://www.bing.com/search", "search": ""}]
body = {"v": 1, "install": "pc-1", "browser": "Edge", "version": "1.0.1", "events": evs, "user": "pat", "computer": "PC-0042"}
st, r = call(plain, "GET", "/api/ext/here")
check("the office address answers 'here' (the extension is in the office)", st == 200 and r == {"here": True}, (st, r))
st, r = call(plain, "GET", "/api/ext/rules", headers={"X-WSA-Ext": token})
check("blocking while away is off unless turned on", st == 200 and r.get("block") is False, (st, r))
st, r = call(plain, "POST", "/api/ext/events", body, headers={"X-WSA-Ext": "wrong"})
check("reports with the wrong key are refused", st == 403, (st, r))
st, r = call(plain, "POST", "/api/ext/events", body, headers={"X-WSA-Ext": token})
check("reports kept (old, non-web, empty and unknown ones dropped)", st == 200 and r["kept"] == 8, (st, r))
_, x = call(ad, "GET", "/api/ext")
dv = x["devices"][0] if x["devices"] else {}
check("the PC is listed: browser, pages, time in front", dv.get("install") == "pc-1" and dv.get("browser") == "Edge"
      and dv.get("pages") == 3 and dv.get("secs") == 140 and dv.get("searches") == 3, x["devices"])
check("...with the user and computer names the PC gave", dv.get("said_user") == "pat" and dv.get("computer") == "PC-0042", dv)
_, sr = call(ad, "GET", "/api/searches?hours=24")
mine = {r["search"]: r for r in sr["searches"] if r.get("via") == "browser"}
check("the same search twice within a minute is listed once", sum(r["search"] == "quarterly report template" for r in sr["searches"]) == 1,
      sr["searches"])
check("searches from the browser on the Searches page, tidied, with the user", "quarterly report template" in mine
      and mine["quarterly report template"]["user"] == "pat" and mine["quarterly report template"]["site"] == "www.bing.com", sr["searches"][:4])
check("...and a worrying one is marked", (mine.get("how to make a bomb") or {}).get("concern") == "violence", mine)
call(ad, "POST", "/api/history/refresh")
_, rep = call(ad, "GET", "/api/history?days=1")
w = [r for r in rep["searches"]["worrying"] if r["search"] == "how to make a bomb"]
check("...and in Reports, once, with the user", len(w) == 1 and w[0]["user"] == "pat", rep["searches"])
call(ad, "POST", "/api/history/refresh")
_, rep = call(ad, "GET", "/api/history?days=1")
check("...not counted again on the next read", sum(r["search"] == "how to make a bomb" for r in rep["searches"]["worrying"]) == 1)
_, pg = call(ad, "GET", "/api/ext/pages?hours=24")
hows = {p["url"]: (p["how"], p["person"]) for p in pg["pages"]}
check("how each page was opened; a redirect is not the person",
      hows.get("https://docs.example.com/report") == ("Clicked a link", True) and hows.get("https://docs.example.com/report2") == ("Redirect", False)
      and hows.get("https://news.example.net/") == ("Typed the address", True) and pg["by_person"] == 2, hows)
check("time in front per site", pg["front"][0] == {"host": "docs.example.com", "secs": 100} and pg["front_secs"] == 140, pg["front"])
check("the help desk can read the pages", call(hd, "GET", "/api/ext/pages?hours=24")[0] == 200)

body2 = dict(body, install="pc-2", user="%LogonUser%", computer="x" * 80, events=[{"k": "nav", "t": now, "url": "https://a.example/", "how": "typed"}])
call(plain, "POST", "/api/ext/events", body2, headers={"X-WSA-Ext": token})
_, x = call(ad, "GET", "/api/ext")
d2 = next((d for d in x["devices"] if d["install"] == "pc-2"), {})
check("a name left as %LogonUser% (policy put in as plain text) or too long is not a name", d2 and not d2.get("said_user") and not d2.get("computer"), d2)
# each browser's own key
INST = "0b6c2a10-1111-4222-8333-000000000042"
st, r = call(plain, "POST", "/api/ext/enrol", {"install": INST, "computer": "LAPTOP-42"}, headers={"X-WSA-Ext": token})
key = r.get("key", "")
check("a browser asks for its own key with the shared one", st == 200 and key, (st, r))
hk = {"X-WSA-Install": INST, "X-WSA-Key": key}
st, r = call(plain, "POST", "/api/ext/events", dict(body, install=INST, events=[{"k": "nav", "t": now, "url": "https://b.example/", "how": "link"}]), headers=hk)
check("...and reports with it", st == 200 and r["kept"] == 1, (st, r))
st, x = call(ad, "PUT", "/api/ext/settings", {"enabled": True, "box": x["box"], "away": "https://filter.example.org:8444", "away_report": "work",
                                              "work_days": [0, 1, 2, 3, 4], "work_from": "08:00", "work_to": "17:30"})
check("away address and working hours saved", st == 200 and x["away"] == "https://filter.example.org:8444" and x["away_report"] == "work"
      and x["work_to"] == "17:30", (st, x))
check("...the away listener started", "enable --now -q wsa-away.service" in open(f"{tmp}/syscmds").read() if os.path.exists(f"{tmp}/syscmds") else False)
reg2 = call(ad, "GET", "/api/ext/policy.reg?browser=edge", raw=True)[1].decode("utf-16")
check("...updates now come from the away address (a laptop that stays away keeps getting them)",
      ";https://filter.example.org:8444/ext/update.xml" in reg2, reg2[:300])
st, _ = call(ad, "PUT", "/api/ext/settings", {"enabled": True, "box": x["box"], "away": "ftp://nope", "away_report": "work"})
check("a bad away address is refused", st == 422, st)
st, _ = call(ad, "PUT", "/api/ext/settings", {"enabled": True, "box": x["box"], "away_report": "work", "work_days": [], "work_from": "08:00", "work_to": "17:00"})
check("working hours need a day", st == 422, st)
crx = call(plain, "GET", "/ext/filter.crx", raw=True)[1]
man = json.loads(zipfile.ZipFile(io.BytesIO(crx[12 + struct.unpack("<I", crx[8:12])[0]:])).read("manifest.json"))
check("the extension may reach the away address", "https://filter.example.org:8444/*" in man["host_permissions"], man["host_permissions"])
dl = next((d for d in x["devices"] if d["install"] == INST), {})
check("the laptop is listed with its own key", dl.get("keyed") is True and dl.get("off") is False, dl)
st, _ = call(hd, "PUT", f"/api/ext/installs/{INST}", {"off": True})
check("the help desk cannot turn a laptop off", st == 403, st)
call(ad, "PUT", f"/api/ext/installs/{INST}", {"off": True})
st, _ = call(plain, "POST", "/api/ext/events", dict(body, install=INST, events=[]), headers=hk)
check("one laptop turned off: its reports are refused", st in (401, 403), st)
st, _ = call(plain, "POST", "/api/ext/events", dict(body, events=[]), headers={"X-WSA-Ext": token})
check("...the others still report", st == 200, st)
_, x = call(ad, "POST", "/api/ext/token")
st, _ = call(plain, "POST", "/api/ext/events", body, headers={"X-WSA-Ext": token})
check("a new key: the old one no longer works", st == 403 and x["token"] != token)
call(ad, "PUT", "/api/ext/settings", {"enabled": False})
check("off: nothing offered", call(plain, "GET", "/ext/filter.crx", raw=True)[0] == 404)
with open(f"{tmp}/logs/admin.jsonl") as f:
    acts = {json.loads(x)["action"] for x in f if '"extension' in x}
check("admin log", {"extension-on", "extension-off", "extension-new-key", "extension-policy-download", "extension-browser-off"} <= acts, acts)
sys.exit(1 if fails else 0)
