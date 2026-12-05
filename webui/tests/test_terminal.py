#!/usr/bin/env python3
"""Settings, Terminal: off by default, password to turn on and to open, one-use tickets, the page's own origin only,
closes when idle or turned off, all in the Admin log. Against a running dev server (tests/test_webui.sh) started with
WSA_TERMINAL_CMD=sh and WSA_TERMINAL_IDLE=6. Usage: test_terminal.py URL LOG_DIR"""
import asyncio
import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.request

import websockets

base, log_dir = sys.argv[1:3]
fails = 0


def session():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), urllib.request.ProxyHandler({})), jar


def call(op, method, path, body=None):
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


ad, jar = session()
call(ad, "POST", "/api/auth/login", {"username": "admin", "password": "admin"})
cookie = "; ".join(f"{c.name}={c.value}" for c in jar)
host = base.split("://", 1)[1]
ORIGIN = f"http://{host}"

hd, _ = session()
call(hd, "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
check("help desk cannot see it", call(hd, "GET", "/api/terminal")[0] == 403)

st, t = call(ad, "GET", "/api/terminal")
check("off by default", st == 200 and t["enabled"] is False and t["open"] == [], (st, t))
st, r = call(ad, "POST", "/api/terminal/open", {"password": "admin"})
check("cannot open while off", st == 409, (st, r))
st, r = call(ad, "PUT", "/api/terminal/settings", {"enabled": True, "password": "nope"})
check("turning on needs the right password", st == 403, (st, r))
st, t = call(ad, "PUT", "/api/terminal/settings", {"enabled": True, "password": "admin"})
check("turned on", st == 200 and t["enabled"] and t["by"] == "admin", (st, t))
st, r = call(ad, "POST", "/api/terminal/open", {"password": "wrong"})
check("opening needs the right password", st == 403, (st, r))


def ticket():
    st, r = call(ad, "POST", "/api/terminal/open", {"password": "admin"})
    return r.get("ticket", "")


async def connect(tk, origin=ORIGIN, with_cookie=True):
    url = base.replace("http", "ws", 1) + "/api/terminal/ws?ticket=" + tk
    hdrs = {"Cookie": cookie} if with_cookie else {}
    try:
        return await websockets.connect(url, origin=origin, additional_headers=hdrs)
    except TypeError:  # older websockets
        return await websockets.connect(url, origin=origin, extra_headers=hdrs)


async def refused(tk, **kw):
    try:
        ws = await connect(tk, **kw)
    except Exception:  # noqa: BLE001 - the handshake was turned down
        return True
    try:
        await asyncio.wait_for(ws.recv(), 3)
    except Exception:  # noqa: BLE001 - closed at once
        return True
    return False


async def read_until(ws, want, secs=8):
    got, notices, closed = "", [], None
    end = time.time() + secs
    while time.time() < end:
        try:
            m = await asyncio.wait_for(ws.recv(), end - time.time())
        except Exception:  # noqa: BLE001
            break
        if isinstance(m, bytes):
            got += m.decode(errors="replace")
        else:
            d = json.loads(m)
            notices += [d["notice"]] if "notice" in d else []
            closed = d.get("closed", closed)
        if want(got, notices, closed):
            break
    return got, notices, closed


async def main():
    check("no ticket: refused", await refused("x" * 32))
    check("another site's page: refused", await refused(ticket(), origin="http://evil.example"))
    check("without the signed-in session: refused", await refused(ticket(), with_cookie=False))
    tk = ticket()
    ws = await connect(tk)
    await ws.send(json.dumps({"r": [100, 30]}))
    await ws.send(json.dumps({"i": "echo hi-$((40+2))\n"}))
    got, _, _ = await read_until(ws, lambda g, n, c: "hi-42" in g)
    check("a shell: what is typed runs", "hi-42" in got, got[-200:])
    _, t = call(ad, "GET", "/api/terminal")
    check("listed as open", len(t["open"]) == 1 and t["open"][0]["user"] == "admin" and t["open"][0]["mine"], t)
    check("the ticket works once", await refused(tk))
    got, notices, closed = await read_until(ws, lambda g, n, c: c, secs=12)
    check("warned, then closed for being idle", notices and closed and "no typing" in closed, (notices, closed))
    ws2 = await connect(ticket())
    await asyncio.sleep(0.5)
    _, t = call(ad, "GET", "/api/terminal")
    sid = t["open"][0]["id"] if t["open"] else ""
    st, _ = call(ad, "POST", "/api/terminal/close", {"id": sid})
    _, _, closed = await read_until(ws2, lambda g, n, c: c)
    check("an administrator can close one", st == 200 and closed == "closed by admin", (st, closed))
    ws3 = await connect(ticket())
    await asyncio.sleep(0.5)
    st, t = call(ad, "PUT", "/api/terminal/settings", {"enabled": False})
    _, _, closed = await read_until(ws3, lambda g, n, c: c)
    check("turning it off closes open terminals", st == 200 and not t["enabled"] and closed == "the terminal was turned off",
          (st, closed))
    await asyncio.sleep(1)
    _, t = call(ad, "GET", "/api/terminal")
    check("none left open", t["open"] == [], t)

asyncio.run(main())
with ad.open(urllib.request.Request(base + "/terminal")) as resp:
    csp = resp.headers.get("Content-Security-Policy", "")
check("the terminal page: framed by this site only", "frame-ancestors 'self'" in csp and "connect-src 'self'" in csp, csp)
with open(f"{log_dir}/admin.jsonl") as f:
    acts = [json.loads(x) for x in f if '"terminal' in x]
kinds = {a["action"] for a in acts}
check("admin log: on, open, close, refused, off",
      {"terminal-on", "terminal-open", "terminal-close", "terminal-refused", "terminal-off"} <= kinds, kinds)
check("admin log: how long and why it closed", any(a["action"] == "terminal-close" and "seconds" in a and a.get("why")
                                                   for a in acts), acts[-2:])
sys.exit(1 if fails else 0)
