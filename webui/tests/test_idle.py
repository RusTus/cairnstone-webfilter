#!/usr/bin/env python3
"""Signing out for being idle: only what the person does counts, not an open tab's own refreshes; an account on
the box taken out of its group loses its session. Usage: test_idle.py"""
import os
import sys
import tempfile
import time
import types

d = tempfile.mkdtemp()
os.environ["WSA_WEB_CONF"] = os.path.join(d, "web.json")
os.environ["WSA_STATE_DIR"] = d
os.environ["WSA_DEV"] = "1"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wsaweb import auth  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def req(method="GET", active=None):
    h = {"x-wsa-active": active} if active else {}
    return types.SimpleNamespace(cookies={auth.COOKIE: "tok"}, method=method, headers=h)


now = time.time()
idle = 60 * 60  # the default: 60 minutes
auth.SESSIONS["tok"] = {"user": "admin", "ip": "127.0.0.1", "exp": now + 8 * 3600, "seen": now - idle + 30,
                        "role": "admin", "checked": now}
check("a background refresh still answers", auth._session(req()) is not None)
check("...but does not count as activity", auth.SESSIONS["tok"]["seen"] < now - idle + 60)
auth.SESSIONS["tok"]["seen"] = now - idle - 5
check("so a forgotten tab is signed out", auth._session(req()) is None)
auth.SESSIONS["tok"]["seen"] = now - idle + 30
check("a click (X-WSA-Active) counts", auth._session(req(active="1")) is not None
      and auth.SESSIONS["tok"]["seen"] >= now)
auth.SESSIONS["tok"]["seen"] = now - idle + 30
check("a change counts", auth._session(req("PUT")) is not None and auth.SESSIONS["tok"]["seen"] >= now)

auth.SESSIONS["tok2"] = {"user": "helpdesk", "ip": "127.0.0.1", "exp": now + 3600, "seen": now, "role": "admin",
                         "checked": 0}
r = types.SimpleNamespace(cookies={auth.COOKIE: "tok2"}, method="GET", headers={})
check("a role that no longer matches the account ends the session", auth._session(r) is None
      and "tok2" not in auth.SESSIONS)
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
