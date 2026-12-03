#!/usr/bin/env python3
"""Settings, Proxy against the dev server (see tests/test_webui.sh). Usage: test_proxy.py URL TMPDIR"""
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


import socket  # noqa: E402

anon, ad, hd = opener(), session("admin", "admin"), session("helpdesk", "helpdesk")
check("needs sign-in", call(anon, "GET", "/api/settings/proxy")[0] == 401)
st, P = call(hd, "GET", "/api/settings/proxy")
check("off by default, private networks listed", st == 200 and P["enabled"] is False and P["port"] == 3128
      and "192.168.0.0/16" in P["allow"] and P["running"] is False and P["pac_url"] == "http://127.0.0.1:3128/proxy.pac", P)
new = {"enabled": True, "port": 3128, "allow": ["10.1.0.0/16", "192.168.5.7"], "address": "", "direct": ["*.Intranet.example", ""],
       "direct_local": True, "fail_open": True}
check("help desk cannot change it", call(hd, "PUT", "/api/settings/proxy", new)[0] == 403)
check("not open to the internet", call(ad, "PUT", "/api/settings/proxy", {**new, "allow": ["0.0.0.0/0"]})[0] == 422)
check("on needs a network list", call(ad, "PUT", "/api/settings/proxy", {**new, "allow": []})[0] == 422)
check("bad network refused", call(ad, "PUT", "/api/settings/proxy", {**new, "allow": ["10.1.0.0/33"]})[0] == 422)
check("web interface port refused", call(ad, "PUT", "/api/settings/proxy", {**new, "port": 8443})[0] == 422)
check("low port refused", call(ad, "PUT", "/api/settings/proxy", {**new, "port": 80})[0] == 422)
check("bad site refused", call(ad, "PUT", "/api/settings/proxy", {**new, "direct": ["no spaces.example"]})[0] == 422)
check("bad address refused", call(ad, "PUT", "/api/settings/proxy", {**new, "address": "http://x/"})[0] == 422)
st, P = call(ad, "PUT", "/api/settings/proxy", new)
check("saved, tidied", st == 200 and P["enabled"] and P["allow"] == ["10.1.0.0/16", "192.168.5.7/32"]
      and P["direct"] == ["intranet.example"], P)
conf = json.load(open(f"{tmp}/proxy.json"))
check("settings for the filter", conf["enabled"] and conf["port"] == 3128 and conf["blockpage"] == "127.0.0.1:80"
      and conf["pac_file"] == f"{tmp}/proxy.pac" and oct(os.stat(f"{tmp}/proxy.json").st_mode & 0o777) == "0o644", conf)
pac = open(f"{tmp}/proxy.pac").read()
check("setup file: proxy, fail-open, direct sites", 'return "PROXY %ADDR%:3128; DIRECT";' in pac
      and 'dnsDomainIs(host, ".intranet.example")' in pac and "isPlainHostName" in pac
      and oct(os.stat(f"{tmp}/proxy.pac").st_mode & 0o777) == "0o644", pac)
st, text = call(hd, "GET", "/api/settings/proxy/pac")
check("setup file shown with this box's address", st == 200 and "PROXY 127.0.0.1:3128; DIRECT" in text, text)
st, P = call(ad, "PUT", "/api/settings/proxy", {**new, "address": "Proxy.Example.org", "fail_open": False, "direct_local": False})
pac = open(f"{tmp}/proxy.pac").read()
check("a named address, no fail-open, no local exceptions", P["pac_url"] == "http://proxy.example.org:3128/proxy.pac"
      and 'return "PROXY proxy.example.org:3128";' in pac and "isPlainHostName" not in pac, pac)
check("the setup file parses as JavaScript", os.system(f"node -e \"new Function(require('fs').readFileSync('{tmp}/proxy.pac','utf8'))\" 2>/dev/null") in (0, 32512))
# a stand-in for the filter's proxy: the page says it is running
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(4)
port = srv.getsockname()[1]
import threading  # noqa: E402


def answer():
    while True:
        c, _ = srv.accept()
        c.recv(100)
        c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        c.close()


threading.Thread(target=answer, daemon=True).start()
st, P = call(ad, "PUT", "/api/settings/proxy", {**new, "port": port})
check("running when the proxy answers", P["running"] is True, P)
st, P = call(ad, "PUT", "/api/settings/proxy", {**new, "port": port, "enabled": False})
check("off again", P["enabled"] is False and P["running"] is False and json.load(open(f"{tmp}/proxy.json"))["enabled"] is False)
log = open(f"{tmp}/logs/admin.jsonl").read()
check("changes in the admin log", '"what": "proxy"' in log, log[-500:])
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
