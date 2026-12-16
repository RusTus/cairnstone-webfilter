#!/usr/bin/env python3
"""Settings, HTTPS inspection against the dev server (see tests/test_webui.sh). Usage: test_inspection.py URL TMPDIR"""
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

base, tmp = sys.argv[1:3]
fails = 0


def opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))


def head(op, path):
    with op.open(urllib.request.Request(base + path)) as r:
        return {k.lower(): v for k, v in r.headers.items()}


def call(op, method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(req) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if r.headers.get_content_type() == "application/json" else raw.decode())
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def session(user, pw):
    op = opener()
    call(op, "POST", "/api/auth/login", {"username": user, "password": pw})
    return op


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


import subprocess  # noqa: E402
import tempfile  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from fastapi import HTTPException  # noqa: E402
from wsaweb.policy import _entry  # noqa: E402


def entry(x):
    try:
        return _entry(x)
    except HTTPException:
        return None


check("policy: page addresses kept, sites tidied", entry("www.YouTube.com/Shorts") == "youtube.com/shorts"
      and entry("https://www.youtube.com/shorts") == "youtube.com"
      and entry("example.com/") == "example.com" and entry("www.example.com") == "example.com"
      and entry("a.example/x y") is None and entry("a.example/maths?q=1") == "a.example/maths?q=1")

anon, ad, hd = opener(), session("admin", "admin"), session("helpdesk", "helpdesk")
check("needs sign-in", call(anon, "GET", "/api/settings/inspection")[0] == 401)
st, I = call(hd, "GET", "/api/settings/inspection")
check("off, no CA yet", st == 200 and I["enabled"] is False and I["ca"] is None and I["built_in"] is True
      and "windowsupdate.com" in I["built_in_list"] and I["available_groups"], I)
grp = I["available_groups"][0]
on = {"enabled": True, "groups": [grp], "exempt": ["https://Health.example/x", "intranet"], "built_in": True, "log_paths": True}
check("help desk cannot change it", call(hd, "PUT", "/api/settings/inspection", on)[0] == 403)
check("help desk cannot make a CA", call(hd, "POST", "/api/settings/inspection/ca", {"mode": "own", "name": "X"})[0] == 403)
check("not on without a CA", call(ad, "PUT", "/api/settings/inspection", on)[0] == 422)

# the box's own CA
st, I = call(ad, "POST", "/api/settings/inspection/ca", {"mode": "own", "name": "Test School"})
check("own CA made", st == 200 and I["ca"]["kind"] == "own" and "Test School inspection CA" in I["ca"]["subject"], I)
key, pem = f"{tmp}/inspect-ca.key", f"{tmp}/inspect-ca.pem"
check("its key is private (0600), the certificate readable", oct(os.stat(key).st_mode & 0o777) == "0o600"
      and oct(os.stat(pem).st_mode & 0o777) == "0o644")
text = subprocess.run(["openssl", "x509", "-noout", "-text", "-in", pem], capture_output=True, text=True).stdout
check("a CA that may only sign sites (pathlen 0), about 10 years", "CA:TRUE, pathlen:0" in text and "Certificate Sign" in text, text[:600])
req = urllib.request.Request(base + "/api/settings/inspection/ca.crt")
with hd.open(req) as r:
    crt = r.read().decode()
    disp = r.headers.get("Content-Disposition", "")
check("certificate download, never the key", "BEGIN CERTIFICATE" in crt and "PRIVATE" not in crt and ".crt" in disp)
check("no groups: not on", call(ad, "PUT", "/api/settings/inspection", {**on, "groups": []})[0] == 422)
check("unknown group refused", call(ad, "PUT", "/api/settings/inspection", {**on, "groups": ["Nobody here"]})[0] == 422)
check("bad exempt site refused", call(ad, "PUT", "/api/settings/inspection", {**on, "exempt": ["no spaces.example"]})[0] == 422)
st, I = call(ad, "PUT", "/api/settings/inspection", on)
check("on, sites tidied", st == 200 and I["enabled"] and I["groups"] == [grp] and I["exempt"] == ["health.example", "intranet"], I)
conf = json.load(open(f"{tmp}/inspect.json"))
check("bridge off unless asked for", conf["bridge"] is False, conf)
conf["http2"] = False  # set by hand (admin guide): the page keeps it
json.dump(conf, open(f"{tmp}/inspect.json", "w"))
st, I = call(ad, "PUT", "/api/settings/inspection", {**on, "bridge": True})
conf = json.load(open(f"{tmp}/inspect.json"))
check("on the bridge too", st == 200 and I["bridge"] is True and conf["bridge"] is True and "bridge_on" in I, I)
check("a hand-set key is kept on save", conf.get("http2") is False and "http2" not in I, conf)
check("settings for the filter", conf["enabled"] and conf["ca_cert"] == pem and conf["ca_key"] == key
      and oct(os.stat(f"{tmp}/inspect.json").st_mode & 0o777) == "0o644", conf)
check("tenant restriction off by default", conf["m365_tenants"] == [] and conf["m365_context"] == ""
      and conf["m365_policy"] == "", conf)
CTX = "0000AAAA-0000-0000-0000-000000000001"
bad = [({"m365_tenants": ["contoso.example"]}, "tenants without the directory ID"),
       ({"m365_context": CTX}, "directory ID without tenants"),
       ({"m365_tenants": ["contoso.example"], "m365_context": "not-a-guid"}, "a bad directory ID"),
       ({"m365_tenants": ["contoso.example\r\nX: y"], "m365_context": CTX}, "a tenant with a line break"),
       ({"m365_tenants": ["intranet"], "m365_context": CTX}, "a tenant without a dot"),
       ({"m365_policy": CTX}, "a v2 policy without its policy ID")]
for extra, what in bad:
    check("refused: " + what, call(ad, "PUT", "/api/settings/inspection", {**on, **extra})[0] == 422, extra)
st, I = call(ad, "PUT", "/api/settings/inspection", {**on, "m365_tenants": [" Contoso.example ", "contoso.example", CTX],
                                                     "m365_context": CTX, "m365_policy": f"{CTX}:{CTX}"})
conf = json.load(open(f"{tmp}/inspect.json"))
check("tenant restriction saved, tidied", st == 200 and conf["m365_tenants"] == ["contoso.example", CTX.lower()]
      and conf["m365_context"] == CTX.lower() and conf["m365_policy"] == f"{CTX}:{CTX}".lower(), conf)
st, I = call(ad, "PUT", "/api/settings/inspection", on)
conf = json.load(open(f"{tmp}/inspect.json"))
check("and off again", st == 200 and conf["m365_tenants"] == [] and conf["m365_policy"] == "", conf)
check("the CA is not replaced while on", call(ad, "POST", "/api/settings/inspection/ca", {"mode": "own", "name": "X"})[0] == 409)
st, I = call(ad, "DELETE", "/api/settings/inspection/ca")
check("removing the CA turns inspection off", st == 200 and I["ca"] is None and not I["enabled"] and not os.path.exists(key), I)

# a subordinate CA from the organisation's CA
st, I = call(ad, "POST", "/api/settings/inspection/ca", {"mode": "request", "name": "Test School"})
check("a request is waiting", st == 200 and I["pending"] and "BEGIN CERTIFICATE REQUEST" in I["csr"] and I["ca"] is None, I)
work = tempfile.mkdtemp()
run = lambda *a: subprocess.run(["openssl", *a], capture_output=True, text=True, cwd=work, check=True)  # noqa: E731
run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "root.key", "-out", "root.pem",
    "-subj", "/CN=Org Root CA", "-days", "30")
with open(f"{work}/req.csr", "w") as f:
    f.write(I["csr"])
with open(f"{work}/ext", "w") as f:
    f.write("basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")
run("x509", "-req", "-in", "req.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-days", "30",
    "-extfile", "ext", "-out", "sub.pem")
with open(f"{work}/ext2", "w") as f:
    f.write("basicConstraints=critical,CA:FALSE\n")
run("x509", "-req", "-in", "req.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-days", "30",
    "-extfile", "ext2", "-out", "leaf.pem")
root, sub, leaf = (open(f"{work}/{n}.pem").read() for n in ("root", "sub", "leaf"))
st, e = call(ad, "POST", "/api/settings/inspection/ca/signed", {"pem": root})
check("a certificate for another key is refused", st == 422 and "keys differ" in e["detail"], e)
st, e = call(ad, "POST", "/api/settings/inspection/ca/signed", {"pem": leaf})
check("a certificate that cannot sign is refused", st == 422 and "Subordinate" in e["detail"], e)
st, I = call(ad, "POST", "/api/settings/inspection/ca/signed", {"pem": root + sub})
check("signed by the organisation's CA (chain pasted root first)", st == 200 and I["ca"]["kind"] == "subordinate"
      and "Org Root CA" in I["ca"]["issuer"] and not I["pending"], I)
chain = open(pem).read()
check("the box's own certificate first, then the chain", chain.index(sub.strip()[:80]) < chain.index(root.strip()[:80]))
check("the request's key is now the CA key", os.path.exists(key) and not os.path.exists(key + ".pending"))
log = open(f"{tmp}/logs/admin.jsonl").read()
check("changes in the admin log", '"what": "https-inspection"' in log and '"ca": "subordinate"' in log)
call(ad, "DELETE", "/api/settings/inspection/ca")

# devices and programs that reject the inspection certificate: only real rejections, with the evidence
import time  # noqa: E402
now = int(time.time())


def untrusted(ip, site, certainty, why, t=None):
    d = {"t": t or now - 60, "client": ip, "server": None, "port": 443, "proto": "https", "sni": site, "alpn": [],
         "ech": False, "group": "Everyone", "action": "untrusted", "category": None, "error": why}
    if certainty:
        d["certainty"] = certainty
    return json.dumps(d)


lines = [untrusted(ip, "a.example", "certain", "sent unknown_ca after our certificate") for ip in ("192.0.2.50", "192.0.2.51", "192.0.2.52")]
lines += [untrusted("192.0.2.50", s, "certain", "sent bad_certificate after our certificate") for s in ("b.example", "c.example")]
lines += [untrusted("192.0.2.53", "d.example", "likely", "hung up after our certificate")] * 2       # twice: not enough
lines += [untrusted("192.0.2.53", "e.example", "likely", "reset the connection after our certificate")] * 3
lines += [untrusted("192.0.2.54", "f.example", None, "connection timed out")]                     # an older filter's line
check("HTTPS block pages: none shown yet", call(ad, "GET", "/api/settings/inspection")[1]["blockpages"]["count"] == 0)
now_t = int(time.time())


def shown(ip, site, action, how="blockpage"):
    return json.dumps({"t": now_t, "client": ip, "server": None, "port": 443, "proto": "https", "sni": site, "alpn": [],
                       "ech": False, "group": grp, "action": action, "category": "social", "how": how})


lines += [shown("192.0.2.60", "social.example", "warn"), shown("192.0.2.61", "blocked.example", "block"),
          shown("192.0.2.61", "fine.example", "allow"),                        # not a block page
          json.dumps({"t": now_t, "client": "192.0.2.61", "server": "198.51.100.1", "port": 443, "proto": "https",
                      "sni": "x.example", "alpn": [], "ech": False, "group": grp, "action": "block", "category": "social"})]
os.makedirs(f"{tmp}/logs", exist_ok=True)
with open(f"{tmp}/logs/flows.jsonl", "a") as f:
    f.write("\n".join(lines) + "\n")
time.sleep(1.5)
st, r = call(ad, "GET", "/api/inspection/rejections")
sites = {x["site"]: x for x in r.get("sites", [])}
b = call(ad, "GET", "/api/settings/inspection")[1]["blockpages"]
check("HTTPS block pages: counted (block and warn on the box's address), with the last", b["count"] == 2
      and b["last"] == now_t, b)
check("rejections: counted per site, with the devices", st == 200 and sorted(sites["a.example"]["devices"])
      == ["192.0.2.50", "192.0.2.51", "192.0.2.52"] and sites["a.example"]["sure"], r)
check("rejections: a site 3 devices reject is suggested for don't inspect", sites["a.example"]["suggest"]
      and not sites["b.example"]["suggest"], sites)
check("rejections: a hang-up twice is not counted, 3 times is (likely)", "d.example" not in sites
      and sites.get("e.example", {}).get("sure") is False, sorted(sites))
check("rejections: older filters' lines (no certainty) are not counted", "f.example" not in sites, sorted(sites))
st, dv = call(ad, "GET", "/api/devices/192.0.2.50")
cr = dv.get("cert_rejects") or {}
check("device page: the count, the evidence and the may-not-have-the-CA hint", cr.get("count") == 3 and cr.get("many")
      and any(x["evidence"] == "sent bad_certificate after our certificate" for x in cr.get("sites", [])), cr)
st, dv = call(ad, "GET", "/api/devices/192.0.2.51")
check("...one site only: no hint", (dv.get("cert_rejects") or {}).get("many") is False, dv.get("cert_rejects"))
_, w = call(ad, "GET", "/api/wall/feed")
cw = [a for a in w["alerts"] if a["kind"] == "cert_rejected"]
check("one wall line for all of them", len(cw) == 1 and cw[0]["devices"] == 4 and cw[0]["suggest"] == 1, cw)
check("don't inspect: a reason is needed", call(ad, "POST", "/api/inspection/rejections/exempt", {"site": "a.example", "reason": "no"})[0] == 422)
check("don't inspect: administrators only", call(hd, "POST", "/api/inspection/rejections/exempt",
                                                 {"site": "a.example", "reason": "vendor app pins its cert"})[0] in (401, 403))
st, x = call(ad, "POST", "/api/inspection/rejections/exempt", {"site": "a.example", "reason": "vendor app pins its cert"})
check("don't inspect: added to the never-inspected list", st == 200 and "a.example" in x["exempt"]
      and "a.example" in call(ad, "GET", "/api/settings/inspection")[1]["exempt"], x)
check("...no longer suggested", not {s["site"]: s for s in call(ad, "GET", "/api/inspection/rejections")[1]["sites"]}["a.example"]["suggest"])
check("...in the admin log with the reason", "vendor app pins its cert" in open(f"{tmp}/logs/admin.jsonl").read())
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
