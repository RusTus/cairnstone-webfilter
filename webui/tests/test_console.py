#!/usr/bin/env python3
"""The box's own screen (wsaweb/console.py) on sample data: every screen draws at the usual console sizes without
losing the web address or the certificate, keys are read right, the menu needs an administrator's password (with a
lock after wrong ones), and the menu's actions call what they should. Usage: python3 webui/tests/test_console.py"""
import copy
import json
import os
import re
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wsaweb import console as c  # noqa: E402

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "console_sample.json")) as f:
    SAMPLE = json.load(f)
fails = 0


def check(name, ok):
    global fails
    print(("ok   " if ok else "FAIL ") + name)
    if not ok:
        fails += 1


def app(data=None, w=100, h=30):
    src = c.SampleSource(copy.deepcopy(data or SAMPLE))
    a = c.App(src, w, h)
    a.refresh(force=True)
    return a, src


def text(gr):
    return "\n".join(gr.row_text(y) for y in range(gr.h))


def keys(a, *ks):
    for k in ks:
        if len(k) > 1 and k not in c.KEYS.values() and k != "esc":
            for ch in k:
                a.key(ch)
        else:
            a.key(k)


def signed_in(data=None, w=100, h=30):
    a, src = app(data, w, h)
    keys(a, "enter", SAMPLE["login"][1], "enter")
    return a, src


# ---- every screen at the usual sizes ----
fp = SAMPLE["status"]["fingerprint"]
for w, h in ((80, 25), (100, 30), (120, 33), (160, 45)):
    for screen in ("status", "signin", "signin-failed", "network", "network-trial", "test", "web", "password",
                   "services", "power", "shell"):
        try:
            gr = c.snapshot(screen, copy.deepcopy(SAMPLE), w, h)
            t = text(gr)
            ok = len(gr.c) == h and all(len(r) == w for r in gr.c)
            if screen == "status":
                ok = ok and "https://192.0.2.10:8443" in t and \
                    "".join(re.findall(r"[0-9A-F]{2}", t.split("(SHA-256)")[1].split("MANAGEMENT")[0])) == fp.replace(":", "")
                ok = ok and "Running" in t and "Through the filter" in t and "The disk is nearly full" in t
            if screen == "web":
                ok = ok and "".join(re.findall(r"[0-9A-F]{2}", t.split("Certificate")[1].split("Only these")[0])) == fp.replace(":", "")
            check(f"{screen} at {w}x{h}", ok)
        except Exception as e:
            check(f"{screen} at {w}x{h}: {e!r}", False)

# the fingerprint in whole bytes, two even lines where they fit
check("fingerprint lines: two of 16 bytes", c.fp_lines(fp, 60) == [":".join(fp.split(":")[:16]), ":".join(fp.split(":")[16:])])
check("fingerprint lines: narrow, none too wide", all(len(x) <= 30 for x in c.fp_lines(fp, 30)) and
      ":".join(c.fp_lines(fp, 30)) == fp)

# the Linux console only has background colours 0-7: never 100-107, and foregrounds 30-37 / 90-97
ansi = c.snapshot("status", copy.deepcopy(SAMPLE), 100, 30).ansi(truecolor=False)
codes = re.findall(r"\x1b\[0;(\d+);(\d+)m", ansi)
check("console colours: 30-37/90-97 on 40-47 only", codes and all((30 <= int(f) <= 37 or 90 <= int(f) <= 97) and
                                                                  40 <= int(b) <= 47 for f, b in codes))
check("terminal colours over SSH: 24-bit", "38;2;" in c.snapshot("status", copy.deepcopy(SAMPLE), 100, 30).ansi(truecolor=True))

# plain characters when the Terminus font could not be loaded
c.FANCY = False
t = text(c.snapshot("status", copy.deepcopy(SAMPLE), 100, 30))
c.FANCY = True
check("without the font: plain characters", "●" not in t and "♦" not in t and "* Through the filter" in t)

# a box with no address yet
d = copy.deepcopy(SAMPLE)
d["status"]["urls"] = []
d["status"]["filter"] = {"running": False, "mode": "inline", "way": "none"}
t = text(c.snapshot("status", d, 100, 30))
check("no address: says to check the cable; filter stopped shown", "No address yet" in t and "Stopped" in t and
      "Bridge not set up" in t)

# many problems: the first ones, then how many more
d = copy.deepcopy(SAMPLE)
d["status"]["problems"] = [{"level": "critical", "title": f"Problem {i}"} for i in range(6)]
t = text(c.snapshot("status", d, 100, 30))
check("many problems: two, then 'and 4 more'", "Problem 1" in t and "Problem 2" not in t and "and 4 more" in t)

# ---- keys ----
check("keys: arrows, tab, shift-tab, enter, backspace, letters",
      c.parse_keys("\x1b[A\x1b[B\t\x1b[Z\rab\x7f") == ["up", "down", "tab", "btab", "enter", "a", "b", "backspace"])
check("keys: lone Esc, function keys ignored", c.parse_keys("\x1b") == ["esc"] and c.parse_keys("\x1b[15~x") == ["x"]
      and c.parse_keys("\x1bOP") == [])

# ---- sign-in ----
a, src = app()
keys(a, "enter")
check("Enter on the status screen: sign-in, password field chosen", a.screen == "signin" and a.signin.current().key == "pw")
keys(a, "nope", "enter")
check("wrong password: stays, says so, field cleared", a.screen == "signin" and a.signin_msg and
      a.signin.get("pw").value == "")
for _ in range(4):
    a.signin.focus = 1
    keys(a, "nope", "enter")
a.signin.focus = 1
keys(a, SAMPLE["login"][1], "enter")
check("five wrong passwords: locked for a while, even the right one", a.screen == "signin" and "Too many" in a.signin_msg[1])
a.locked_until = 0
a.signin.focus = 1
keys(a, SAMPLE["login"][1], "enter")
check("right password after the lock: the menu, in the Admin log as NAME (console)", a.screen == "menu" and
      src.user == "root (console)" and ("audit", "console", {"what": "signed in"}) in src.done)
keys(a, "esc")
check("Esc from the list: signed out, back to status", a.screen == "status" and src.user == "root")
a, src = app()
keys(a, "enter", "esc")
check("Esc on sign-in: back to status", a.screen == "status")
a, src = signed_in()
a.last_key -= c.App.IDLE + 1
a.tick()
check("idle in the menu: signed out", a.screen == "status")

# ---- network address ----
a, src = signed_in()
keys(a, "enter")   # into the page: Name chosen
keys(a, "tab", "right")   # Address: Fixed
pg = a.pages[0]
check("Fixed: the address fields open", pg.form.get("mode").value == "static" and pg.form.get("address").enabled)
pg.form.focus = [f.key for f in pg.form.fields].index("address")
keys(a, *["backspace"] * 20, "192.0.2.20/24")
pg.form.focus = [f.key for f in pg.form.fields].index("save")
keys(a, "enter")
check("Save: the Settings page's code, with the new address", src.done[-1][:4] == ("put_network", "webfilter", "static",
                                                                                   "192.0.2.20/24"))
check("then on trial with Keep / Undo", pg.form.fields and pg.form.fields[0].key == "keep" and "on trial" in text(a.draw()))
keys(a, "enter")
check("Keep", ("keep",) in src.done and not src.d["network"]["pending"])
a, src = signed_in()
keys(a, "enter", "tab", "right")
pg = a.pages[0]
pg.form.focus = [f.key for f in pg.form.fields].index("address")
keys(a, *["backspace"] * 20, "not-an-address")
pg.form.focus = [f.key for f in pg.form.fields].index("save")
keys(a, "enter")
check("a wrong address: refused, said in red", pg.msg and pg.msg[0] == c.RED_T and "address" in pg.msg[1])
d = copy.deepcopy(SAMPLE)
d["network"]["managed"] = False
a, src = signed_in(d)
check("a port set up elsewhere: only the name", not a.pages[0].form.get("address").enabled and
      not a.pages[0].form.get("mode").enabled and "ifupdown" in a.pages[0].msg[1])

# ---- web interface ----
a, src = signed_in()
keys(a, "down", "down", "enter", "enter")
check("Let any address open it", ("allow_all",) in src.done and "Any address" in text(a.draw()))

# ---- admin password ----
a, src = signed_in()
keys(a, "down", "down", "down", "enter")
pg = a.pages[3]
keys(a, "tab", "short", "tab", "short")
pg.form.focus = [f.key for f in pg.form.fields].index("set")
keys(a, "enter")
check("too short: refused", "8 characters" in (pg.msg or (0, ""))[1] and not any(x[0] == "password" for x in src.done))
pg.form.get("pw1").value, pg.form.get("pw2").value = "a-long-password", "a-long-passwore"
keys(a, "enter")
check("not the same twice: refused", "not the same" in pg.msg[1])
pg.form.get("pw2").value = "a-long-password"
keys(a, "enter")
check("set", ("password", "root") in src.done and pg.form.get("pw1").value == "")
pg.form.focus = 0
keys(a, "right")
pg.form.focus = [f.key for f in pg.form.fields].index("totp")
keys(a, "enter")
check("two-step sign-in off for the account chosen", ("totp_off", "admin") in src.done)

# ---- services, power ----
a, src = signed_in()
for _ in range(4):
    keys(a, "down")
keys(a, "enter", "down", "enter")
check("Services: Enter restarts the one chosen", ("restart", "wsa-blockpage") in src.done)
a, src = signed_in()
for _ in range(5):
    keys(a, "down")
keys(a, "enter", "enter")
check("Restart: asks to press again first", not any(x[0] == "power" for x in src.done) and "again" in a.pages[5].msg[1])
keys(a, "enter")
check("then restarts", ("power", "restart") in src.done)

# ---- fonts ----
check("font for 1920x1080: Terminus 32x16 (120x33)", c.pick_font(1920, 1080).endswith("Lat15-Terminus32x16.psf.gz"))
check("font for 1024x768: Terminus 20x10 (102x38)", c.pick_font(1024, 768).endswith("Lat15-Terminus20x10.psf.gz"))
check("font for 640x480: 80x25 at least", c.pick_font(640, 480).endswith("Lat15-Terminus16.psf.gz"))

# ---- the DNS check, against a small server here ----
srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
srv.bind(("127.0.0.1", 0))
port = srv.getsockname()[1]


orig = socket.socket.sendto


def answer():
    data, peer = srv.recvfrom(1500)
    orig(srv, data[:2] + struct.pack(">H", 0x8180) + data[4:], peer)


threading.Thread(target=answer, daemon=True).start()
socket.socket.sendto = lambda self, q, addr: orig(self, q, (addr[0], port))
ms = c.dns_query("127.0.0.1", "example.com")
check("DNS check: an answer is timed", ms is not None and ms < 2000)
t0 = time.monotonic()
ms = c.dns_query("127.0.0.1", "example.com", timeout=0.3)
socket.socket.sendto = orig
check("DNS check: no answer is None", ms is None and time.monotonic() - t0 < 2)

print("all ok" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
