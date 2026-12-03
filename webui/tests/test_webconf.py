#!/usr/bin/env python3
"""Who may open the web interface (webconf.allowed) and the lock-out check on saving. Usage: test_webconf.py"""
import os
import sys
import tempfile
import types

d = tempfile.mkdtemp()
os.environ["WSA_WEB_CONF"] = os.path.join(d, "web.json")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from fastapi import HTTPException  # noqa: E402

from wsaweb import settings, webconf  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


check("no list: everyone", webconf.allowed("203.0.113.9") and webconf.allowed("2001:db8::1"))
webconf.save({"allow": ["192.168.10.0/24", "10.0.0.25/32"], "idle_minutes": 30, "session_hours": 4})
check("listed network and address", webconf.allowed("192.168.10.77") and webconf.allowed("10.0.0.25"))
check("others refused", not webconf.allowed("192.168.11.1") and not webconf.allowed("10.0.0.26") and not webconf.allowed("2001:db8::1"))
check("the box itself always", webconf.allowed("127.0.0.1") and webconf.allowed("::1"))
check("IPv4 written as IPv6", webconf.allowed("::ffff:192.168.10.5"))
check("rubbish refused", not webconf.allowed("nonsense"))
check("times read back", webconf.load()["idle_minutes"] == 30 and webconf.load()["session_hours"] == 4)

settings.WEB_PORT = 8443
settings.system = lambda: types.SimpleNamespace(web_port_now=lambda: 8443, UNDO_SECS=120, WEB_PENDING=os.path.join(d, "none.json"), p=lambda x: x)
settings.audit = lambda *a, **k: None
req = lambda ip: types.SimpleNamespace(client=types.SimpleNamespace(host=ip))  # noqa: E731
body = settings.WebIn(port=8443, allow=["192.168.20.0/24"], idle_minutes=60, session_hours=8)
try:
    settings.put_web(body, req("192.168.10.77"), "admin")
    check("a list without me is refused", False)
except HTTPException as e:
    check("a list without me is refused", e.status_code == 422 and "192.168.10.77" in e.detail, e.detail)
check("...and nothing saved", webconf.load()["allow"] == ["192.168.10.0/24", "10.0.0.25/32"])
r = settings.put_web(settings.WebIn(port=8443, allow=["192.168.10.0/24"], idle_minutes=60, session_hours=8),
                     req("192.168.10.77"), "admin")
check("a list with me is saved", r["saved"] and webconf.load()["allow"] == ["192.168.10.0/24"], r)
os.unlink(webconf.WEB_CONF)
check("file deleted from a console: everyone again", webconf.allowed("203.0.113.9"))
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
