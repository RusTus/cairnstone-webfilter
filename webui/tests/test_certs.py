#!/usr/bin/env python3
"""The box certificate (Status page): Let's Encrypt through a stand-in certbot, upload, built-in.
Usage: test_certs.py URL TMPDIR (see tests/test_webui.sh)"""
import http.cookiejar
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

base, tmp = sys.argv[1], sys.argv[2]
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                     urllib.request.ProxyHandler({}))
fails = 0
TOKEN = "cf-Test_token_0123456789abcdefABCDEF"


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


def wait():
    for _ in range(100):
        st, c = call("GET", "/api/cert")
        if not c["job"].get("running"):
            return c
        time.sleep(0.2)
    return c


def le(**kw):
    return call("POST", "/api/cert/letsencrypt", {"name": "filter.example.com", "provider": "cloudflare", **kw})


check("needs sign-in", call("GET", "/api/cert")[0] == 401)
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, c = call("GET", "/api/cert")
builtin_pin = c["current"]["pin"]
check("current certificate", st == 200 and c["current"]["kind"] == "builtin" and len(builtin_pin or "") == 64, c)
check("a name is needed", le(name="filter")[0] == 422)
check("a token is needed the first time", le()[0] == 422)
check("a strange token is refused", le(token="bad token\ndns_x = y")[0] == 422)
check("a strange email is refused", le(token=TOKEN, email="not an email")[0] == 422)

st, r = le(token=TOKEN, email="admin@example.com")
check("Let's Encrypt request starts", st == 200 and r["running"], r)
c = wait()
cur = c["current"]
check("certificate issued and installed", c["job"].get("ok") and cur["names"] == ["filter.example.com"]
      and cur["kind"] == "letsencrypt" and cur["pin"] != builtin_pin, c)
check("the web interface is restarted", os.path.exists(f"{tmp}/restarted"))
ini = f"{tmp}/acme/cloudflare.ini"
check("token kept root-only", os.stat(ini).st_mode & 0o777 == 0o600 and TOKEN in open(ini).read())
check("the token is never sent back", TOKEN not in json.dumps(c) and c["letsencrypt"]["cloudflare"]["saved"])
calls = [json.loads(x) for x in open(f"{tmp}/le/calls.jsonl")]
check("certbot asked to keep the key and use the deploy hook", "--reuse-key" in calls[-1] and "--deploy-hook" in calls[-1]
      and calls[-1][calls[-1].index("--email") + 1] == "admin@example.com", calls[-1])
st, setup = call("GET", "/api/users/setup")
check("domain controller pin follows the certificate", setup["pin"] == cur["pin"], setup["pin"])

le_pin = cur["pin"]
le()   # saved token reused; certbot keeps the key
c = wait()
check("again: same key, so the pin stays", c["job"].get("ok") and c["current"]["pin"] == le_pin, c["current"])

le(name="fail.example.com")
c = wait()
check("a failed challenge is reported with certbot's output", c["job"].get("ok") is False
      and any("fail.example.com" in x for x in c["job"]["log"]) and c["current"]["pin"] == le_pin, c["job"])

st, r = le(provider="rfc2136", server="192.0.2.53", key_name="acme-key.", secret="not base64!")
check("RFC 2136: a bad secret is refused", st == 422, r)
st, r = le(provider="rfc2136", server="192.0.2.53", key_name="acme-key.", secret="c2VjcmV0c2VjcmV0", algorithm="hmac-sha512")
c = wait()
ini2 = open(f"{tmp}/acme/rfc2136.ini").read()
check("RFC 2136 works and its settings are kept (not the secret)", st == 200 and c["job"].get("ok")
      and "dns_rfc2136_algorithm = HMAC-SHA512" in ini2 and c["letsencrypt"]["rfc2136"]["key_name"] == "acme-key"
      and "c2VjcmV0c2VjcmV0" not in json.dumps(c), c["letsencrypt"])

st, r = le(provider="godaddy", gd_key="only_a_key_here")
check("GoDaddy: key and secret both needed", st == 422, r)
st, r = le(provider="godaddy", name="denied.example.com", gd_key="gd_key_0123456789", secret="gd_secret_0123456789")
check("GoDaddy: a refused account is reported before certbot runs", st == 422 and "refused" in r.get("detail", ""), r)
n = len(open(f"{tmp}/le/calls.jsonl").readlines())
st, r = le(provider="godaddy", gd_key="gd_key_0123456789", secret="gd_secret_0123456789")
c = wait()
gdi = f"{tmp}/acme/godaddy.ini"
calls = [json.loads(x) for x in open(f"{tmp}/le/calls.jsonl")]
check("GoDaddy works through the hooks", st == 200 and c["job"].get("ok") and len(calls) == n + 1
      and calls[-1][calls[-1].index("--manual-auth-hook") + 1].endswith("fake_godaddy.py auth"), calls[-1])
check("GoDaddy secret kept root-only and never sent back", os.stat(gdi).st_mode & 0o777 == 0o600
      and "gd_secret_0123456789" in open(gdi).read() and "gd_secret_0123456789" not in json.dumps(c)
      and c["letsencrypt"]["godaddy"]["saved"] and c["letsencrypt"]["provider"] == "godaddy", c["letsencrypt"])

# the test (staging) certificate first, then the real one: certbot must not keep the test one
le(name="test.example.com", staging=True)
c = wait()
check("test certificate first", c["job"].get("ok") and "STAGING" in (c["current"].get("issuer") or ""), c["current"])
le(name="test.example.com")
c = wait()
calls = [json.loads(x) for x in open(f"{tmp}/le/calls.jsonl")]
check("then the real one: renewal forced, the test certificate replaced", c["job"].get("ok") and "--force-renewal" in calls[-1]
      and "--test-cert" not in calls[-1] and "STAGING" not in (c["current"].get("issuer") or ""), (c["current"], calls[-1]))
le(name="test2.example.com", staging=True)
wait()
rconf = f"{tmp}/le/renewal/wsa-web.conf"
open(rconf, "w").write(open(rconf).read().replace("staging-v02", "v02"))   # certbot's record lost: no forced renewal
le(name="test2.example.com")
c = wait()
check("a test certificate left in place after asking for a real one is reported, not 'installed'",
      c["job"].get("ok") is False and "kept the test certificate" in c["job"].get("message", ""), c["job"])

# upload own
d = f"{tmp}/own"
os.makedirs(d)
for n in ("a", "b"):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=own.example.com",
                    "-keyout", f"{d}/{n}.key", "-out", f"{d}/{n}.crt"], check=True, capture_output=True)
crt, key, other = (open(f"{d}/{x}").read() for x in ("a.crt", "a.key", "b.key"))
check("upload: a key from another certificate is refused", call("POST", "/api/cert/upload", {"cert": crt, "key": other})[0] == 422)
check("upload: not PEM is refused", call("POST", "/api/cert/upload", {"cert": "hello", "key": key})[0] == 422)
st, r = call("POST", "/api/cert/upload", {"cert": crt, "key": key})
st, c = call("GET", "/api/cert")
check("upload installs it", st == 200 and c["current"]["kind"] == "own" and c["current"]["names"] == ["own.example.com"], c["current"])
check("upload stops Let's Encrypt renewals", not os.path.exists(f"{tmp}/le/renewal/wsa-web.conf"))
check("the old certificate is kept as .bak", os.path.exists(f"{tmp}/web.pem.bak"))

st, r = call("POST", "/api/cert/builtin")
st, c = call("GET", "/api/cert")
check("back to the built-in certificate", c["current"]["kind"] == "builtin" and c["current"]["pin"] == builtin_pin, c["current"])
log = open(f"{tmp}/logs/admin.jsonl").read()
check("changes are in the admin log", log.count('"action": "certificate"') >= 5)

sys.exit(1 if fails else 0)
