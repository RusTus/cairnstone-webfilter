#!/usr/bin/env python3
"""Block page tests: a fake filter socket answers "why" and "continue"; the page is fetched over HTTP."""
import http.client
import json
import os
import re
import socket
import sys
import tempfile
import threading
import urllib.parse
from http.server import ThreadingHTTPServer

tmp = tempfile.mkdtemp()
os.environ["WSA_DNS_SOCKET"] = os.path.join(tmp, "dns.sock")
os.environ["WSA_REQUESTS_DIR"] = os.path.join(tmp, "requests")
os.environ["WSA_REQUESTS_CONF"] = os.path.join(tmp, "requests.json")
os.environ["WSA_BRANDING"] = os.path.join(tmp, "branding.json")
os.environ["WSA_BRANDING_LOGO"] = os.path.join(tmp, "logo")
os.environ["WSA_LANGUAGE"] = os.path.join(tmp, "language.json")
os.environ["WSA_PROXY_PAC"] = os.path.join(tmp, "proxy.pac")
os.environ["WSA_INSPECT_CRL"] = os.path.join(tmp, "inspect.crl")
os.makedirs(os.environ["WSA_REQUESTS_DIR"])
sys.path.insert(0, os.path.dirname(__file__))
import blockpage as bp  # noqa: E402

fails = 0
continued = []


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def fake_filter():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(bp.DNS_SOCKET)
    s.listen(8)

    def loop():
        while True:
            c, _ = s.accept()
            with c:
                parts = c.makefile().readline().split()
                if len(parts) != 3:
                    continue
                cmd, ip, name = parts
                if cmd == "continue":
                    continued.append((ip, name))
                    r = {"ok": name.endswith("casino.example")}
                elif name.endswith("casino.example") and (ip, name) not in continued:
                    r = {"blocked": True, "warn": True, "category": "gambling", "group": "Everyone", "minutes": 60}
                elif name.endswith("games.example"):
                    r = {"blocked": True, "warn": False, "category": "games", "group": "Staff"}
                elif name.endswith("evil.example"):
                    r = {"blocked": True, "warn": False, "category": "malware", "group": "Everyone"}
                else:
                    r = {"blocked": False, "group": "Everyone"}
                c.sendall((json.dumps(r) + "\n").encode())
    threading.Thread(target=loop, daemon=True).start()


fake_filter()
srv = ThreadingHTTPServer(("127.0.0.1", 0), bp.Handler)
srv.tls = False
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]


def req(method, host, path="/", body=None, lang=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": host, **(headers or {})}
    if lang:
        h["Accept-Language"] = lang
    if body is not None:
        body = urllib.parse.urlencode(body)
        h["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    return r.status, r.read().decode()


st, text = req("GET", "evil.example")
check("block page", st == 403 and "This site is blocked" in text and "Continue" not in text)
st, text = req("GET", "www.casino.example", "/tables?x=1")
check("warning page with Continue", st == 403 and "Continue to the site" in text and "60 minutes" in text, text[:300])
form = dict(re.findall(r'name="(\w+)" value="([^"]*)"', text))
form = {k: v.replace("&amp;", "&") for k, v in form.items()}
check("the form carries the site and path", form.get("site") == "www.casino.example" and form.get("path") == "/tables?x=1", form)

bad = dict(form, mac="0" * 64)
st, text = req("POST", "www.casino.example", "/__continue", bad)
check("a forged Continue is refused", st == 403 and not continued, (st, continued))
st, text = req("POST", "www.casino.example", "/__continue", dict(form, site="other.casino.example"))
check("Continue only for the site it was shown for", st == 403 and not continued)
st, text = req("POST", "www.casino.example", "/__continue", form)
check("Continue opens the site", st == 200 and continued == [("127.0.0.1", "www.casino.example")]
      and 'url=http://www.casino.example/tables?x=1' in text, (st, continued))
st, text = req("POST", "x", "/__continue", dict(form, path="//evil.example/"))
check("no redirect to another site", "//evil.example" not in text)

# access requests
check("no request form for a security category", 'action="/__request"' not in req("GET", "evil.example")[1])
st, text = req("GET", "games.example")
check("request form on a blocked page", st == 403 and 'action="/__request"' in text and "Ask for access" in text)
rf = dict(re.findall(r'name="(site|t|mac)" value="([^"]*)"', text))
spool = os.environ["WSA_REQUESTS_DIR"]
st, text = req("POST", "games.example", "/__request", dict(rf, who="Pat", why="Training video for <b>work</b>"))
files = [f for f in os.listdir(spool) if not f.startswith(".")]
check("request sent", st == 200 and "Request sent" in text and len(files) == 1, (st, files))
rec = json.load(open(os.path.join(spool, files[0])))
check("...saved with what the filter knows", rec["site"] == "games.example" and rec["category"] == "games"
      and rec["group"] == "Staff" and rec["client"] == "127.0.0.1" and rec["who"] == "Pat" and "<b>" in rec["why"], rec)
check("...readable by the box only (0600)", oct(os.stat(os.path.join(spool, files[0])).st_mode & 0o777) == "0o600")
st, text = req("POST", "games.example", "/__request", dict(rf, why="again"))
check("asking twice for a site is not sent twice", "Already asked" in text and len(os.listdir(spool)) == 1)
st, text = req("POST", "games.example", "/__request", dict(rf, mac="0" * 64, why="x"))
check("a forged request is refused", st == 403)
st, text = req("POST", "x", "/__request", dict(rf, site="evil.example", why="x"))
check("a request cannot be moved to another site", st == 403)
st, text = req("POST", "games.example", "/__request", dict(rf, why="   "))
check("a reason is needed", st == 400)
for i in range(6):
    st, text = req("GET", f"s{i}.games.example")
    f2 = dict(re.findall(r'name="(site|t|mac)" value="([^"]*)"', text))
    st, text = req("POST", f"s{i}.games.example", "/__request", dict(f2, why="need it"))
check("at most 5 requests an hour from a device", st == 429, st)
with open(os.environ["WSA_REQUESTS_CONF"], "w") as f:
    json.dump({"enabled": False}, f)
check("no form when requests are turned off", 'action="/__request"' not in req("GET", "games.example")[1])
with open(os.environ["WSA_REQUESTS_CONF"], "w") as f:
    json.dump({"enabled": True, "auto_decline": ["games.example"]}, f)
check("no form for a site the administrators always decline", 'action="/__request"' not in req("GET", "games.example")[1]
      and 'action="/__request"' in req("GET", "other.games.example")[1])
with open(os.environ["WSA_REQUESTS_CONF"], "w") as f:
    json.dump({"enabled": False}, f)

# what matched, and the administrator's link (written by the web interface at an admin's sign-in)
info = {"category": "gambling", "group": "Staff", "entry": "casino.example"}
html_ = bp.page("www.casino.example", "192.0.2.5", info, "dark")
check("the page says which entry matched", "casino.example</dd>" in html_ and ">Matched<" in html_)
check("no admin link before an admin has signed in", "#/allow" not in html_)
check("no Came from without a redirect", ">Came from<" not in html_)
html_ = bp.page("www.casino.example", "192.0.2.5", dict(info, **{"from": "poker.example"}), "dark")
check("sent here by another site: says where from", ">Came from<" in html_ and "poker.example</span>" in html_
      and "sent you here" in html_)
check("...also in another language", "Viene de" in bp.page("www.casino.example", "192.0.2.5",
      dict(info, **{"from": "poker.example"}), "dark", lang="es"))
with open(os.environ["WSA_REQUESTS_CONF"], "w") as f:
    json.dump({"enabled": False, "admin_url": "https://192.0.2.1:8443"}, f)
html_ = bp.page("www.casino.example", "192.0.2.5", info, "dark")
check("admin link to the web interface's confirm box",
      'href="https://192.0.2.1:8443/#/allow?site=www.casino.example&amp;group=Staff&amp;category=gambling"' in html_, html_[-600:])
check("no admin link for a security category",
      "#/allow" not in bp.page("bad.example", "192.0.2.5", dict(info, category="malware"), "dark"))
with open(os.environ["WSA_REQUESTS_CONF"], "w") as f:
    json.dump({"enabled": False, "admin_url": "javascript:alert(1)"}, f)
check("a bad admin address is not linked", "#/allow" not in bp.page("www.casino.example", "192.0.2.5", info, "dark"))
# the sign-in page for devices nobody is signed in on (written by the web interface)
with open(os.environ["WSA_REQUESTS_CONF"], "w") as f:
    json.dump({"enabled": False, "signin_url": "https://filter.example.com:8443"}, f)
check("no sign-in link while the page is off", "/signin" not in bp.page("www.casino.example", "192.0.2.5", info, "dark"))
with open(bp.STAFF, "w") as f:
    json.dump({"signin": True, "named": ["192.0.2.6"]}, f)
check("sign-in link for a device nobody is signed in on",
      'href="https://filter.example.com:8443/signin"' in bp.page("www.casino.example", "192.0.2.5", info, "dark"))
check("...not for a device someone is signed in on",
      "/signin" not in bp.page("www.casino.example", "192.0.2.6", info, "dark"))
check("...in another language too", "/signin" in bp.page("www.casino.example", "192.0.2.5", info, "dark", lang="de"))

def probe(host, path, client):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("GET", path, headers={"Host": host, "X-WSA-Client": client})
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read().decode()


# sign-in networks: the online checks of phones and computers
st, h, text = probe("captive.apple.com", "/hotspot-detect.html", "192.0.2.5")
check("online check of a device nobody is signed in on: to the sign-in page",
      st == 302 and h.get("Location") == "https://filter.example.com:8443/signin", (st, h))
st, h, text = probe("connectivitycheck.gstatic.com", "/generate_204", "192.0.2.6")
check("...a signed-in device gets the usual answer (Android)", st == 204 and text == "", (st, text))
st, h, text = probe("captive.apple.com", "/hotspot-detect.html", "192.0.2.6")
check("...(Apple)", st == 200 and "<BODY>Success</BODY>" in text, (st, text))
st, h, text = probe("www.msftconnecttest.com", "/connecttest.txt", "192.0.2.6")
check("...(Windows)", st == 200 and text == "Microsoft Connect Test", (st, text))
st, h, text = probe("nmcheck.gnome.org", "/check_network_status.txt", "192.0.2.6")
check("...(Linux)", st == 200 and h.get("X-NetworkManager-Status") == "online", (st, h))
with open(bp.STAFF, "w") as f:
    json.dump({"named": []}, f)
st, h, text = probe("captive.apple.com", "/hotspot-detect.html", "192.0.2.5")
check("sign-in page off: every device gets the usual answer", st == 200 and "Success" in text, (st, h))
os.unlink(bp.STAFF)

# branding
st, text = req("GET", "evil.example")
check("no branding: no organisation bar, no logo", 'class="org"' not in text and "/__logo" not in text)
check("no logo yet: /__logo is not found", req("GET", "evil.example", "/__logo")[0] == 404)
with open(os.environ["WSA_BRANDING"], "w") as f:
    json.dump({"name": "Northfield <School>", "contact": "the IT office, room 12", "theme": "light",
               "block_title": "Not here, {site}", "block_text": "{organisation} blocks {category} for {policy}.\n\n"
               "Device {device}. <script>alert(1)</script> {unknown}", "warn_title": "Think first",
               "warn_text": "Line one\nline two"}, f)
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 40
with open(os.environ["WSA_BRANDING_LOGO"], "wb") as f:
    f.write(PNG)
st, text = req("GET", "evil.example")
check("organisation name, escaped", "Northfield &lt;School&gt;" in text and 'class="org"' in text)
check("logo shown", '<img src="/__logo"' in text)
check("own title with the site", "Not here, evil.example" in text)
check("placeholders filled", "Northfield &lt;School&gt; blocks Malware for Everyone." in text and "Device 127.0.0.1." in text)
check("text is escaped, not HTML", "<script>" not in text and "&lt;script&gt;" in text)
check("unknown placeholder left as it is", "{unknown}" in text)
check("blank line: new paragraph", text.count("<p>") >= 2)
check("contact named when there is no form", "contact the IT office, room 12" in text)
check("theme from the branding", ":root{" in text and "prefers-color-scheme" not in text)
st, text = req("GET", "b.casino.example")
check("warning page: own title, line break kept", "Think first" in text and "Line one<br>line two" in text)
c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
c.request("GET", "/__logo", headers={"Host": "anything.example"})
r = c.getresponse()
check("logo served on any blocked name", r.status == 200 and r.getheader("Content-Type") == "image/png" and r.read() == PNG)
with open(os.environ["WSA_BRANDING_LOGO"], "wb") as f:
    f.write(b"<svg onload=alert(1)>")
check("not a picture: not shown or served", "/__logo" not in req("GET", "evil.example")[1]
      and req("GET", "evil.example", "/__logo")[0] == 404)

# the inspection CA's revocation list
check("no revocation list yet: not found", req("GET", "192.0.2.1", "/__inspect.crl")[0] == 404)
with open(os.environ["WSA_INSPECT_CRL"], "wb") as f:
    f.write(b"\x30\x82\x01\x00crl")
c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
c.request("GET", "/__inspect.crl", headers={"Host": "192.0.2.1"})
r = c.getresponse()
check("revocation list served as it is", r.status == 200 and r.getheader("Content-Type") == "application/pkix-crl"
      and r.read() == b"\x30\x82\x01\x00crl")

# languages (Settings, Language)
os.unlink(os.environ["WSA_BRANDING"])
os.unlink(os.environ["WSA_BRANDING_LOGO"])


def lang_conf(**d):
    with open(os.environ["WSA_LANGUAGE"], "w") as f:
        json.dump(d, f)
    os.utime(os.environ["WSA_LANGUAGE"], ns=(1, os.stat(os.environ["WSA_LANGUAGE"]).st_mtime_ns + 10 ** 9))


st, text = req("GET", "evil.example", lang="de-DE,de;q=0.9")
check("by default: the browser's language", "Diese Website ist gesperrt" in text and 'lang="de"' in text)
check("by default, none we have: English", "This site is blocked" in req("GET", "evil.example", lang="ja")[1])
lang_conf(people="en", fallback="en")
st, text = req("GET", "evil.example", lang="de-DE,de;q=0.9")
check("one language: English whatever the browser says", "This site is blocked" in text and 'lang="en"' in text)
lang_conf(people="auto", fallback="en")
st, text = req("GET", "evil.example", lang="de-DE,de;q=0.9,en;q=0.5")
check("auto: the browser's language", "Diese Website ist gesperrt" in text and "Schadsoftware" in text and 'lang="de"' in text
      and "Ihren Administrator" in text, text[:600])
st, text = req("GET", "evil.example", lang="ja,fr;q=0.8,de;q=0.5")
check("auto: the first one we have", "Ce site est bloqué" in text)
check("auto: none we have, the fallback", "This site is blocked" in req("GET", "evil.example", lang="ja")[1])
check("auto: no header, the fallback", "This site is blocked" in req("GET", "evil.example")[1])
st, text = req("GET", "es.casino.example", lang="es")
check("warning page translated", "Continuar al sitio" in text and "60 minutos" in text and "Juegos de azar" in text, text[:600])
st, text = req("POST", "games.example", "/__request", {"site": "games.example", "t": "1", "mac": "x"}, lang="nl")
check("request answers translated", "Aanvraag niet verstuurd" in text and "verlopen" in text, text[:400])
lang_conf(people="it", fallback="en")
check("one language for everyone", "Questo sito è bloccato" in req("GET", "evil.example", lang="de")[1])
with open(os.environ["WSA_BRANDING"], "w") as f:
    json.dump({"block_title": "Nicht hier: {site}"}, f)
st, text = req("GET", "evil.example")
check("Branding's own text wins, the rest translated", "Nicht hier: evil.example" in text and "Questa rete filtra" in text)
lang_conf(people="en", region="en-US", clock="")
check("time as in the region (12-hour)", re.search(r"\d\d/\d\d/\d{4} \d\d:\d\d [AP]M", req("GET", "evil.example")[1]))
lang_conf(people="en", region="en-GB", clock="")
check("time as in the region (24-hour, day first)", re.search(r"<dd>\d\d/\d\d/\d{4} \d\d:\d\d</dd>", req("GET", "evil.example")[1]))
check("a used-up limit says so", bp.label_of("limit:games", bp.EN) == "Daily limit used up: Games"
      and bp.label_of("limit:all", bp.EN) == "Daily limit used up")
check("every language has every text", all(set(bp.TEXT[x]) == set(bp.EN) and set(bp.TEXT[x]["cats"]) == set(bp.EN["cats"]) for x in bp.TEXT))
# proxy mode: the client's address from the proxy on this box; the browser setup file
st, text = req("GET", "evil.example", headers={"X-WSA-Client": "10.9.8.7"})
check("proxy: the device named by the proxy", st == 403 and "10.9.8.7" in text, text[:800])
check("proxy: the header only from this box", bp.client_of("10.0.0.5", "10.9.8.7") == "10.0.0.5"
      and bp.client_of("127.0.0.1", "nonsense") == "127.0.0.1" and bp.client_of("::ffff:127.0.0.1", "::ffff:10.1.1.1") == "10.1.1.1")
check("proxy: no setup file yet, no setup file", "FindProxyForURL" not in req("GET", "wpad", "/wpad.dat")[1])
with open(os.environ["WSA_PROXY_PAC"], "w") as f:
    f.write('function FindProxyForURL(url, host) { return "PROXY %ADDR%:3128; DIRECT"; }')
st, text = req("GET", "wpad", "/wpad.dat")
check("proxy: WPAD file with this box's address", st == 200 and "PROXY 127.0.0.1:3128; DIRECT" in text, text)
# My status: the group's blocked and warned categories, limits, and this device's own requests only
import time as _t  # noqa: E402
with open(bp.STAFF, "w") as f:
    json.dump({"groups": {"Everyone": {"block": ["malware", "gambling"], "warn": ["games"], "safe_search": True,
                                       "limits": [{"categories": ["social_networks"], "minutes": 30}]}},
               "requests": {"127.0.0.1": [{"site": "allowed.example", "t": 1700000000, "status": "allowed",
                                           "until": int(_t.time()) + 3600},
                                          {"site": "no.example", "t": 1700000100, "status": "declined"}],
                            "192.0.2.9": [{"site": "someone-else.example", "t": 1700000000, "status": "pending"}]}}, f)
with open(os.path.join(bp.REQUESTS_DIR, "1700000200-abc.json"), "w") as f:
    json.dump({"t": 1700000200, "client": "127.0.0.1", "site": "fresh.example", "why": "work"}, f)
st, text = req("GET", "127.0.0.1")
check("the filter's own address shows My status", st == 200 and "What is blocked for me" in text, text[:300])
check("...the group's blocked and warned categories", "Gambling" in text and "Malware" in text and "Games" in text)
check("...limits and SafeSearch", "30 minutes a day" in text and "Social networks" in text and "SafeSearch is on" in text)
check("...this device's requests, answered and not yet picked up", "allowed.example" in text and "Allowed until" in text
      and "Declined" in text and "fresh.example" in text and "Waiting" in text)
check("...not another device's", "someone-else.example" not in text)
st, text = req("GET", "games.example", "/__me")
check("/__me on any name", st == 200 and "What is blocked for me" in text and "Staff" in text, text[:300])
check("the block page links to it", 'href="/__me"' in req("GET", "games.example")[1])
os.unlink(bp.STAFF)
check("no status file yet: the page still works", req("GET", "127.0.0.1")[0] == 200)
for n in os.listdir(bp.REQUESTS_DIR):
    os.unlink(os.path.join(bp.REQUESTS_DIR, n))

# a blocked download (named by the proxy on this box): its own title, the file, no request form
lang_conf(people="en", fallback="en")
st, text = req("GET", "files.example", "/get/x.exe", headers={"X-WSA-Client": "10.9.8.7",
               "X-WSA-Download": "category=dl:programs; file=Invoice%20%3Cscript%3E.exe"})
check("download: its own page", st == 403 and "This download is blocked" in text and "Programs" in text
      and "Invoice &lt;script&gt;.exe" in text and "<script>" not in text and "/__request" not in text, text[:1200])
check("download: header only from this box", bp.download_of("10.0.0.5", "category=dl:programs; file=a.exe") is None
      and bp.download_of("127.0.0.1", "category=nope; file=a.exe") is None
      and bp.download_of("127.0.0.1", "category=dl:encrypted; file=") == {"category": "dl:encrypted", "file": "-"})
lang_conf(people="fr", fallback="en")
check("download page translated", "Ce téléchargement est bloqué" in req("GET", "files.example", headers={
      "X-WSA-Download": "category=dl:disk_images; file=a.iso"})[1])
check("virus page translated", "Ce fichier contient un virus" in req("GET", "files.example", headers={
      "X-WSA-Download": "category=virus; file=a.zip; virus=Win.Test.EICAR_HDB-1"})[1])
lang_conf(people="en", fallback="en")
st, text = req("GET", "files.example", "/r.zip", headers={"X-WSA-Download": "category=virus; file=report.zip; virus=Eicar-Test-Signature"})
check("virus: its own page with the file and the virus", st == 403 and "This file holds a virus" in text
      and "report.zip" in text and "Eicar-Test-Signature" in text and "/__request" not in text, text[:1200])
check("virus: name from the header", bp.download_of("127.0.0.1", "category=virus; file=a; virus=X%20Y")["virus"] == "X Y")

# ---- denial of service (security audit) ----
import ssl, subprocess, time  # noqa: E401,E402
st, hdrs = None, {}
c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
c.request("GET", "/", headers={"Host": "games.example"})
r = c.getresponse()
r.read()
check("pages cannot be framed by another site", r.getheader("X-Frame-Options") == "DENY"
      and "frame-ancestors 'none'" in (r.getheader("Content-Security-Policy") or ""))
s1 = socket.create_connection(("127.0.0.1", port), timeout=5)
s1.sendall(b"POST /__continue HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n" + b"a" * 100000)
s1.settimeout(5)
try:
    got = s1.recv(100)
except OSError:
    got = b""
s1.close()
check("a negative Content-Length is not read to the end of the connection", got.startswith(b"HTTP/1."), got)
d = tempfile.mkdtemp()
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=t",
                "-keyout", d + "/k", "-out", d + "/c"], capture_output=True, check=True)
with open(d + "/p", "w") as f:
    f.write(open(d + "/k").read() + open(d + "/c").read())
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(d + "/p")
tsrv = bp.Server(("127.0.0.1", 0), bp.Handler, ctx)
threading.Thread(target=tsrv.serve_forever, daemon=True).start()
idle = socket.create_connection(("127.0.0.1", tsrv.server_address[1]))  # says nothing at all
time.sleep(0.2)
cc = ssl.create_default_context()
cc.check_hostname, cc.verify_mode = False, ssl.CERT_NONE  # (test only: its own throwaway certificate)
try:
    c = http.client.HTTPSConnection("127.0.0.1", tsrv.server_address[1], timeout=5, context=cc)
    c.request("GET", "/", headers={"Host": "games.example"})
    ok = c.getresponse().status == 403
except OSError as e:
    ok = False
check("HTTPS: one silent connection does not hold up the others", ok)
idle.close()

# from the filter on this box (wsa-dns answers port 443): a PROXY line with the device's address, then its TLS
a, b = socket.socketpair()
a.sendall(b"PROXY TCP4 192.0.2.5 192.0.2.1 50000 443\r\n\x16\x03\x01")
check("PROXY line: the device's address", bp.proxy_line(b, ("127.0.0.1", 9)) == ("192.0.2.5", 50000))
check("PROXY line: the TLS after it is left unread", b.recv(3) == b"\x16\x03\x01")
a.sendall(b"PROXY TCP4 192.0.2.5 192.0.2.1 50000 443\r\n")
check("PROXY line: only from this box", bp.proxy_line(b, ("192.0.2.9", 9)) is None)
a.close(); b.close()
a, b = socket.socketpair()
a.sendall(b"GET / HTTP/1.1\r\n")
check("PROXY line: anything else is refused", bp.proxy_line(b, ("127.0.0.1", 9)) is None)
a.close(); b.close()
psrv = bp.Server(("127.0.0.1", 0), bp.Handler, ctx, proxied=True)
threading.Thread(target=psrv.serve_forever, daemon=True).start()
raw = socket.create_connection(("127.0.0.1", psrv.server_address[1]), timeout=5)
raw.sendall(b"PROXY TCP4 192.0.2.5 192.0.2.1 50000 443\r\n")
tls = cc.wrap_socket(raw, server_hostname="games.example")
tls.sendall(b"GET / HTTP/1.1\r\nHost: games.example\r\nConnection: close\r\n\r\n")
got = b""
while True:
    x = tls.recv(65536)
    if not x:
        break
    got += x
check("HTTPS from the filter: the page, for the device named in the PROXY line", got.startswith(b"HTTP/1.0 403") or got.startswith(b"HTTP/1.1 403"), got[:80])
tls.close()
raw = socket.create_connection(("127.0.0.1", psrv.server_address[1]), timeout=5)
try:
    cc.wrap_socket(raw, server_hostname="games.example")
    ok = False
except (ssl.SSLError, OSError):
    ok = True
check("HTTPS from the filter: without a PROXY line, nothing", ok)

print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
