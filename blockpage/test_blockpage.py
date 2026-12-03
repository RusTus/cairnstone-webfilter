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
                cmd, ip, name = c.makefile().readline().split()
                if cmd == "continue":
                    continued.append((ip, name))
                    r = {"ok": name.endswith("casino.example")}
                elif name.endswith("casino.example") and (ip, name) not in continued:
                    r = {"blocked": True, "warn": True, "category": "gambling", "group": "Everyone", "minutes": 60}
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


def req(method, host, path="/", body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": host}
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
sys.exit(1 if fails else 0)
