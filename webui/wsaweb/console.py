"""The box's own screen (tty1, wsa-console.service): what anyone at the box needs to reach it, and a small menu for
the things that must be done there (an address, a lost password, a restart) behind an administrator's password.

Status (no sign-in): the web address with its port, the certificate fingerprint to compare with the browser's, the
management port and its addresses, whether the filter is running and which way traffic goes, and anything wrong.
Menu (Enter, then an administrator's account and password): Network address (the Settings page's own code, so a
change undoes itself after 2 minutes unless kept), Test the network, Web interface, Admin password, Services,
Restart or shut down, Shell. Everything done here is in the Admin log as "NAME (console)".

Drawn in text mode on the Linux console, in the web interface's colours: the console's 16 colours are redefined
(ESC ] P) and a Terminus font sized to the screen is loaded, falling back to plain characters without it.
`--html SCREEN --data FILE` draws one screen from sample data as HTML (tests and screenshots).
"""
from __future__ import annotations

import html as _html
import ipaddress
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback

# ---- colours: index = the console's colour number (backgrounds can only be 0-7) ----
HEX = ["12171d", "ff7a68", "3cc98d", "f7b545", "1b222b", "2a3440", "2fb6c9", "c9d1da",
       "7d8895", "ff7a68", "3cc98d", "f7b545", "5b97cc", "a184e6", "2fb6c9", "ffffff"]
BG, RED, GREEN, AMBER, PANEL, FIELD, TEAL, TEXT = range(8)
DIM, RED_T, GREEN_T, AMBER_T, BLUE, PURPLE, TEAL_T, WHITE = range(8, 16)

GLYPHS = {"dot": ("●", "*"), "logo": ("♦", "*"), "down": ("▾", "v"), "bar": ("┃", "|"), "sep": ("·", "-"),
          "more": ("…", "..."), "updown": ("↑↓", "Up/Down"), "lr": ("←→", "Left/Right"), "ok": ("√", "+"),
          "x": ("×", "x")}
FANCY = True


def g(name: str) -> str:
    return GLYPHS[name][0 if FANCY else 1]


class Grid:
    """A screen of cells (character, foreground, background)."""

    def __init__(self, w: int, h: int):
        self.w, self.h = w, h
        self.c = [[[" ", TEXT, BG] for _ in range(w)] for _ in range(h)]

    def fill(self, x: int, y: int, w: int, h: int, bg: int) -> None:
        for r in range(max(0, y), min(self.h, y + h)):
            for col in range(max(0, x), min(self.w, x + w)):
                self.c[r][col] = [" ", TEXT, bg]

    def text(self, x: int, y: int, t: str, fg: int = TEXT, bg: int | None = None, maxw: int | None = None) -> int:
        """Write t at (x, y), cut at maxw (with …) and at the screen's edge; bg None keeps what is there."""
        if maxw is not None and len(t) > maxw:
            t = t[:max(0, maxw - 1)] + (g("more") if FANCY and maxw > 0 else "")[:maxw]
        if 0 <= y < self.h:
            for i, ch in enumerate(t):
                if 0 <= x + i < self.w:
                    cell = self.c[y][x + i]
                    cell[0], cell[1] = ch, fg
                    if bg is not None:
                        cell[2] = bg
        return x + len(t)

    def segs(self, x: int, y: int, segs, maxw: int | None = None) -> int:
        end = None if maxw is None else x + maxw
        for t, fg, *bg in segs:
            if end is not None and x >= end:
                break
            x = self.text(x, y, t, fg, bg[0] if bg else None, None if end is None else end - x)
        return x

    def row_text(self, y: int) -> str:
        return "".join(c[0] for c in self.c[y])

    def ansi(self, truecolor: bool) -> str:
        out, last = ["\x1b[H"], None
        for y, row in enumerate(self.c):
            out.append(f"\x1b[{y + 1};1H")
            for ch, fg, bg in row:
                if (fg, bg) != last:
                    if truecolor:
                        f, b = HEX[fg], HEX[bg]
                        out.append(f"\x1b[0;38;2;{int(f[:2], 16)};{int(f[2:4], 16)};{int(f[4:], 16)};"
                                   f"48;2;{int(b[:2], 16)};{int(b[2:4], 16)};{int(b[4:], 16)}m")
                    else:   # the Linux console: 90-97 are 30-37 bright (colours 8-15)
                        out.append(f"\x1b[0;{30 + fg if fg < 8 else 90 + fg - 8};{40 + bg}m")
                    last = (fg, bg)
                out.append(ch)
        return "".join(out)

    def html(self) -> str:
        rows = []
        for row in self.c:
            parts, cur, buf = [], None, ""
            for ch, fg, bg in row:
                if (fg, bg) != cur and buf:
                    parts.append(f'<span style="color:#{HEX[cur[0]]};background:#{HEX[cur[1]]}">{_html.escape(buf)}</span>')
                    buf = ""
                cur = (fg, bg)
                buf += ch
            if buf:
                parts.append(f'<span style="color:#{HEX[cur[0]]};background:#{HEX[cur[1]]}">{_html.escape(buf)}</span>')
            rows.append(f'<div class="r">{"".join(parts)}</div>')
        return ("<!doctype html><meta charset=utf-8><title>Console</title><style>body{margin:0;background:#000}"
                f".s{{display:inline-block;background:#{HEX[BG]}}}.r{{height:30px;white-space:pre;"
                "font:24px/30px 'Terminus','DejaVu Sans Mono',monospace}.r span{display:inline-block;height:30px}"
                "</style><div class=s>" + "".join(rows) + "</div>")


# ---- what the screens show: the box itself (Source) or sample data (SampleSource) ----
USER_SUFFIX = " (console)"


class Refused(Exception):
    pass


def _err(e: Exception) -> str:
    return str(getattr(e, "detail", None) or e) or e.__class__.__name__


class Source:
    """The box: through the web interface's own modules, so both say and do the same."""

    def __init__(self):
        self.user = "root"

    # -- status --
    def status(self) -> dict:
        from . import settings
        out = {"version": "", "port": settings.WEB_PORT, "urls": [], "fingerprint": "", "mgmt": {}, "filter": {},
               "problems": [], "hostname": socket.gethostname()}
        out["version"] = _try(lambda: _short(__import__("wsaweb.update", fromlist=["build"]).build().get("commit", "")), "")
        port = _try(lambda: settings.system().web_port_now(), settings.WEB_PORT)
        out["port"] = port
        net = _try(lambda: settings.get_network(self.user), {}) or {}
        iface = net.get("iface")
        addr = (net.get("address") or "").split("/")[0]
        if not addr and net.get("v4"):
            addr = str(net["v4"][0]).split("/")[0]
        suffix = "" if port == 443 else f":{port}"
        if addr:
            out["urls"].append(f"https://{addr}{suffix}")
        fq = net.get("hostname", "") + ("." + net["domain"] if net.get("domain") else "")
        if net.get("domain"):
            out["urls"].append(f"https://{fq}{suffix}")
        out["fingerprint"] = _try(fingerprint, "")
        link = _try(lambda: _link(iface), {}) if iface else {}
        out["mgmt"] = {"iface": iface, "address": net.get("address") or "", "mode": net.get("mode") or "",
                       "gateway": net.get("gateway") or "", "dns": net.get("dns") or [], "name": fq or out["hostname"],
                       **link}
        out["filter"] = _try(self._filter, {})
        out["problems"] = _try(lambda: self._problems(net), [])
        return out

    def _filter(self) -> dict:
        from . import connection, health, status
        sv = status.services()
        way = _try(health.path, {}) or {}
        ids = _systemctl("is-active", "wsa-ids")
        return {"running": sv.get("wsa-dns") == "active", "mode": _try(connection.mode, "inline"),
                "way": way.get("way"), "hardware_bypass": way.get("hardware_bypass"), "ids": ids,
                "unconfirmed": way.get("unconfirmed")}

    def _problems(self, net: dict) -> list[dict]:
        from . import health, status
        out = []
        for name, state in status.services().items():
            if state not in ("active", "activating", "reloading"):
                out.append({"level": "critical" if name in ("wsa-dns", "wsa-web") else "serious",
                            "title": f"{SERVICE_NAMES.get(name, name)} is not running ({state})"})
        if net.get("pending"):
            out.append({"level": "warning", "title": "A network change is on trial: keep it in Menu, Network address"})
        s, ds, sp = health.sensors(), health.disks(), health.space()
        out += [{"level": p["level"], "title": p["title"]} for p in health.problems(s, ds, sp)]
        return out

    # -- sign-in --
    def sign_in(self, user: str, pw: str) -> bool:
        from .auth import is_admin
        from .pamauth import authenticate
        if not user or not pw or not is_admin(user):
            return False
        ok = authenticate(user, pw, service="login")
        if ok:
            self.user = user + USER_SUFFIX
        return ok

    def audit(self, action: str, **what) -> None:
        from .auth import audit
        _try(lambda: audit(self.user, action, **what))

    # -- network --
    def network(self) -> dict:
        from . import settings
        return settings.get_network(self.user)

    def put_network(self, hostname: str, mode: str, address: str, gateway: str, dns: list[str]) -> dict:
        from . import settings
        try:
            return settings.put_network(settings.NetIn(hostname=hostname, mode=mode, address=address, gateway=gateway,
                                                       dns=dns), self.user)
        except Exception as e:  # HTTPException, ValidationError
            raise Refused(_err(e))

    def keep_network(self) -> None:
        from . import settings
        try:
            settings.keep_network(self.user)
        except Exception as e:
            raise Refused(_err(e))

    def undo_network(self) -> None:
        from . import settings
        try:
            settings.undo_network(self.user)
        except Exception as e:
            raise Refused(_err(e))

    # -- web interface --
    def web(self) -> dict:
        from . import settings, webconf
        c = webconf.load()
        return {"port": settings.system().web_port_now(), "allow": c.get("allow") or [],
                "pending": settings._web_pending()}

    def web_allow_all(self) -> None:
        from . import webconf
        c = webconf.load()
        before = c.get("allow")
        webconf.save({**c, "allow": []})
        self.audit("settings", what="web interface", changed=["allow"], allow=[], before={"allow": before})

    def restart(self, unit: str) -> None:
        r = subprocess.run([SYSTEMCTL, "restart", unit + ".service"], capture_output=True, text=True, timeout=90)
        if r.returncode:
            raise Refused((r.stderr or r.stdout).strip()[-200:] or f"Could not restart {unit}.")
        self.audit("console", what="restart service", service=unit)

    # -- accounts --
    def accounts(self) -> list[dict]:
        from .auth import accounts
        return [a for a in accounts() if a["role"] == "admin" and not a.get("directory")]

    def set_password(self, user: str, pw: str) -> None:
        if user not in [a["user"] for a in self.accounts()]:
            raise Refused("Not an administrator on this box.")
        r = subprocess.run(["chpasswd"], input=f"{user}:{pw}\n", capture_output=True, text=True, timeout=30)
        if r.returncode:
            raise Refused((r.stderr or "chpasswd failed").strip()[-200:])
        self.audit("console", what="password set", account=user)

    def totp_off(self, user: str) -> None:
        from . import totp
        totp.remove(user)
        self.audit("two-step sign-in", what="reset", account=user)

    # -- services, power --
    def services(self) -> dict[str, str]:
        from . import status
        sv = dict(status.services())
        sv["wsa-ids"] = _systemctl("is-active", "wsa-ids")
        return sv

    def power(self, what: str) -> None:
        self.audit("console", what=what)
        subprocess.Popen([SYSTEMCTL, "reboot" if what == "restart" else "poweroff"])

    # -- tests --
    def neighbours(self, iface: str | None) -> list[dict]:
        r = subprocess.run(["ip", "-j", "neigh", "show", *(["dev", iface] if iface else [])],
                           capture_output=True, text=True, timeout=10)
        out = []
        for n in json.loads(r.stdout or "[]"):
            if n.get("dst") and ":" not in n["dst"]:
                out.append({"ip": n["dst"], "mac": n.get("lladdr", ""), "state": " ".join(n.get("state") or [])})
        return sorted(out, key=lambda n: tuple(int(x) for x in n["ip"].split(".")))[:40]


SYSTEMCTL = os.environ.get("WSA_SYSTEMCTL", "systemctl")
SERVICE_NAMES = {"wsa-dns": "Filter", "wsa-blockpage": "Block page", "wsa-guard": "Bypass guard",
                 "wsa-web": "Web interface", "wsa-sense": "Device watch", "wsa-identify": "Identify devices",
                 "wsa-ids": "Intrusion detection"}


def _try(fn, default=None):
    try:
        return fn()
    except Exception:
        return default


def _short(commit: str) -> str:
    return commit[:7] if re.fullmatch(r"[0-9a-f]{7,40}", commit or "") else (commit or "")


def _systemctl(*args: str) -> str:
    try:
        r = subprocess.run([SYSTEMCTL, *args], capture_output=True, text=True, timeout=5)
        return (r.stdout.split() or ["unknown"])[0]
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _link(iface: str) -> dict:
    base = os.path.join(os.environ.get("WSA_SYSFS", "/sys/class/net"), iface)
    with open(os.path.join(base, "carrier")) as f:
        up = f.read().strip() == "1"
    speed = None
    try:
        with open(os.path.join(base, "speed")) as f:
            mb = int(f.read().strip())
        speed = (f"{mb // 1000} Gb/s" if mb % 1000 == 0 else f"{mb / 1000:g} Gb/s") if mb >= 1000 else f"{mb} Mb/s"
    except (OSError, ValueError):
        pass
    return {"link": up, "speed": speed if up and speed and not speed.startswith("-") else None}


def fp_lines(fp: str, width: int) -> list[str]:
    """A fingerprint in lines of whole bytes that fit width."""
    parts = fp.split(":")
    per = max(1, (width + 1) // 3)
    if len(parts) % per and len(parts) <= per * 2 and len(parts) % 2 == 0 and len(parts) // 2 <= per:
        per = len(parts) // 2   # two even lines rather than a long one and a short one
    return [":".join(parts[i:i + per]) for i in range(0, len(parts), per)]


def fingerprint(path: str | None = None) -> str:
    """SHA-256 of the web interface's certificate, as browsers show it."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    with open(path or os.environ.get("WSA_WEB_CERT", "/etc/wsa/web.pem"), "rb") as f:
        pem = f.read()
    m = re.search(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)
    cert = x509.load_pem_x509_certificate(m.group(0))
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


class SampleSource(Source):
    """Sample data (tests, screenshots): example addresses only."""

    def __init__(self, data: dict):
        super().__init__()
        self.d = data
        self.done = []

    def status(self):
        return self.d["status"]

    def sign_in(self, user, pw):
        ok = (user, pw) == (self.d.get("login", ["root", "root"])[0], self.d.get("login", ["root", "root"])[1])
        if ok:
            self.user = user + USER_SUFFIX
        return ok

    def audit(self, action, **what):
        self.done.append(("audit", action, what))

    def network(self):
        return self.d["network"]

    def put_network(self, hostname, mode, address, gateway, dns):
        self.done.append(("put_network", hostname, mode, address, gateway, dns))
        if mode == "static":
            try:
                ipaddress.ip_interface(address)
            except ValueError:
                raise Refused("Not an address with its size (like 192.0.2.10/24).")
        self.d["network"]["pending"] = {"left": 120}
        return {"network": True}

    def keep_network(self):
        self.done.append(("keep",))
        self.d["network"]["pending"] = None

    def undo_network(self):
        self.done.append(("undo",))
        self.d["network"]["pending"] = None

    def web(self):
        return self.d["web"]

    def web_allow_all(self):
        self.done.append(("allow_all",))
        self.d["web"]["allow"] = []

    def restart(self, unit):
        self.done.append(("restart", unit))

    def accounts(self):
        return self.d["accounts"]

    def set_password(self, user, pw):
        self.done.append(("password", user))

    def totp_off(self, user):
        self.done.append(("totp_off", user))

    def services(self):
        return self.d["services"]

    def power(self, what):
        self.done.append(("power", what))

    def neighbours(self, iface):
        return self.d.get("neighbours", [])


# ---- forms ----
class Field:
    def __init__(self, key: str, label: str, kind: str = "text", value: str = "", options=None, width: int = 28,
                 enabled: bool = True, hint: str = ""):
        self.key, self.label, self.kind, self.value = key, label, kind, value
        self.options = options or []   # choice: [(value, label)]; buttons: label only
        self.width, self.enabled, self.hint = width, enabled, hint


class Form:
    """Fields and buttons, moved through with Tab / arrows; returns a button's key when it is pressed."""

    def __init__(self, fields: list[Field]):
        self.fields = fields
        self.focus = 0
        self._skip(1)

    def _skip(self, step: int) -> None:
        n = len(self.fields)
        for _ in range(n):
            f = self.fields[self.focus % n]
            if f.enabled and f.kind != "info":
                break
            self.focus = (self.focus + step) % n

    def get(self, key: str) -> Field:
        return next(f for f in self.fields if f.key == key)

    def current(self) -> Field:
        return self.fields[self.focus]

    def move(self, step: int) -> None:
        self.focus = (self.focus + step) % len(self.fields)
        self._skip(step)

    def key(self, k: str) -> str | None:
        f = self.current()
        if k in ("tab", "down"):
            self.move(1)
        elif k in ("btab", "up"):
            self.move(-1)
        elif f.kind == "choice" and k in ("left", "right", " "):
            vals = [v for v, _ in f.options]
            i = vals.index(f.value) if f.value in vals else 0
            f.value = vals[(i + (-1 if k == "left" else 1)) % len(vals)]
            return "changed:" + f.key
        elif f.kind == "button" and k in ("enter", " "):
            return f.key
        elif f.kind in ("text", "secret"):
            if k == "enter":
                self.move(1)
            elif k == "backspace":
                f.value = f.value[:-1]
            elif len(k) == 1 and k.isprintable() and len(f.value) < 200:
                f.value += k
        elif k == "enter":
            self.move(1)
        return None

    def draw(self, gr: Grid, x: int, y: int, w: int, focused: bool, label_w: int = 12) -> int:
        """Rows: one per field, a blank row between fields; buttons that follow each other share a row."""
        i = 0
        while i < len(self.fields):
            f = self.fields[i]
            on = focused and i == self.focus
            if f.kind == "button":
                bx = x
                while i < len(self.fields) and self.fields[i].kind == "button":
                    b = self.fields[i]
                    on = focused and i == self.focus
                    t = f"  {b.label}  "
                    fg, bg = (BG, TEAL) if on else ((TEXT if b.enabled else DIM), FIELD)
                    gr.text(bx, y, t, fg, bg)
                    bx += len(t) + 2
                    i += 1
                y += 2
                continue
            if on:
                gr.text(x - 2, y, g("bar"), TEAL_T)
            gr.text(x, y, f.label, TEAL_T if on else DIM, maxw=label_w - 1)
            fx = x + label_w
            if f.kind == "info":
                gr.text(fx, y, f.value, TEXT, maxw=w - label_w)
            elif f.kind == "choice":
                cx = fx
                for v, lab in f.options:
                    sel = v == f.value
                    t = f"  {lab}  "
                    gr.text(cx, y, t, BG if sel else (TEXT if f.enabled else DIM), TEAL if sel else FIELD)
                    cx += len(t) + 1
                if on:
                    gr.text(cx + 1, y, g("lr"), DIM)
            else:
                fw = min(f.width, w - label_w)
                val = ("•" if FANCY else "*") * len(f.value) if f.kind == "secret" else f.value
                if len(val) > fw - 3:
                    val = val[-(fw - 3):]
                gr.text(fx, y, " " * fw, WHITE if f.enabled else DIM, FIELD)
                gr.text(fx + 1, y, val, WHITE if f.enabled else DIM, FIELD)
                if on:
                    gr.text(fx + 1 + len(val), y, " ", BG, TEAL)
                elif f.hint and not f.value:
                    gr.text(fx + 1, y, f.hint, DIM, FIELD, maxw=fw - 2)
            y += 2
            i += 1
        return y


# ---- pages of the menu ----
class Page:
    title = ""
    intro = ""

    def __init__(self, app: "App"):
        self.app = app
        self.form = Form([])
        self.msg: tuple[int, str] | None = None   # (colour, text)

    @property
    def src(self) -> Source:
        return self.app.src

    def load(self) -> None:
        pass

    def tick(self) -> None:
        pass

    def key(self, k: str) -> None:
        a = self.form.key(k)
        if a:
            try:
                self.act(a)
            except Refused as e:
                self.msg = (RED_T, str(e))
            except Exception as e:
                self.msg = (RED_T, _err(e))

    def act(self, a: str) -> None:
        pass

    def draw(self, gr: Grid, x: int, y: int, w: int, h: int, focused: bool) -> None:
        gr.text(x, y, self.title.upper(), TEAL_T)
        y += 1
        if self.intro:
            gr.text(x, y, self.intro, DIM, maxw=w)
            y += 1
        y = self.body(gr, x, y + 1, w, h, focused)
        if self.msg:
            for line in wrap(self.msg[1], w):
                gr.text(x, y, line, self.msg[0])
                y += 1

    def body(self, gr: Grid, x: int, y: int, w: int, h: int, focused: bool) -> int:
        return self.form.draw(gr, x, y, w, focused)


def wrap(t: str, w: int) -> list[str]:
    out, line = [], ""
    for word in t.split():
        if line and len(line) + 1 + len(word) > w:
            out.append(line)
            line = word
        else:
            line = (line + " " + word) if line else word
    return out + ([line] if line else [])


class NetworkPage(Page):
    title = "Network address"
    intro = "How this box gets the address you manage it on"

    def load(self) -> None:
        self.msg = None
        try:
            n = self.src.network()
        except Exception as e:
            self.net, self.form = {}, Form([])
            self.msg = (RED_T, _err(e))
            return
        self.net = n
        pend = n.get("pending")
        self.deadline = time.monotonic() + (pend.get("left") or 0) if pend else None
        if pend:
            self.form = Form([Field("keep", "Keep them", "button"), Field("undo", "Undo now", "button")])
            return
        managed = n.get("managed", False)
        static = n.get("mode") == "static"
        v4 = (n.get("address") or "")
        self.form = Form([
            Field("name", "Name", value=n.get("hostname", ""), width=30),
            Field("mode", "Address", "choice", value="static" if static else "dhcp",
                  options=[("dhcp", "Automatic (DHCP)"), ("static", "Fixed")], enabled=managed),
            Field("iface", "Port", "info", value=n.get("iface") or "not known"),
            Field("address", "IP address", value=v4, width=30, enabled=managed and static, hint="192.0.2.10/24"),
            Field("gateway", "Gateway", value=n.get("gateway") or "", width=30, enabled=managed and static),
            Field("dns", "DNS", value="  ".join(n.get("dns") or []), width=30, enabled=managed and static,
                  hint="up to 3, spaces between"),
            Field("save", "Save", "button"), Field("cancel", "Cancel", "button")])
        if not managed:
            self.msg = (AMBER_T, "This port is set up by something other than Debian's network settings (ifupdown): "
                                 "only the name can be changed here.")

    def act(self, a: str) -> None:
        f = self.form
        if a == "changed:mode":
            static = f.get("mode").value == "static"
            for k in ("address", "gateway", "dns"):
                f.get(k).enabled = static
            return
        if a == "cancel":
            self.load()
            return
        if a == "save":
            mode = f.get("mode").value
            dns = f.get("dns").value.replace(",", " ").split()
            r = self.src.put_network(f.get("name").value.strip(), mode, f.get("address").value.strip(),
                                     f.get("gateway").value.strip(), dns if mode == "static" else [])
            self.load()
            if r.get("network"):
                self.msg = (GREEN_T, "Saved. Check the box answers on its new address, then keep the change.")
            else:
                self.msg = (GREEN_T, "Saved.")
        elif a == "keep":
            self.src.keep_network()
            self.load()
            self.msg = (GREEN_T, "Kept: the new settings stay.")
        elif a == "undo":
            self.src.undo_network()
            self.net["pending"] = None
            self.form = Form([])
            self.msg = (GREEN_T, "Going back to the old settings (a few seconds)...")
            self.app.later(4, self.load)

    def tick(self) -> None:
        if getattr(self, "deadline", None) and time.monotonic() > self.deadline:
            self.deadline = None
            self.app.later(3, self.load)   # undone by now: show what is in place

    def body(self, gr, x, y, w, h, focused):
        p = (getattr(self, "net", None) or {}).get("pending")
        if p:
            m, s = divmod(max(0, int((self.deadline or 0) - time.monotonic() + 0.999)) if self.deadline else 0, 60)
            gr.text(x, y, " New settings on trial ", BG, AMBER)
            gr.text(x + 25, y, f"undone by themselves in {m}:{s:02d}", AMBER_T)
            y += 2
            for line in wrap("Check that the box answers on its new address (from a PC, or Test the network here), "
                             "then keep them.", w):
                gr.text(x, y, line, DIM)
                y += 1
            return self.form.draw(gr, x, y + 1, w, focused)
        y = self.form.draw(gr, x, y, w, focused)
        if self.form.fields:
            for line in wrap("A new address undoes itself after 2 minutes unless you keep it, so a mistake cannot "
                             "lock you out.", w):
                gr.text(x, y, line, DIM)
                y += 1
            y += 1
        return y


class TestPage(Page):
    title = "Test the network"
    intro = "Checks from this box: port, gateway, DNS, internet"

    def load(self) -> None:
        self.msg = None
        self.lines: list[tuple[int, str, str]] = []   # (colour, label, result)
        self.running = False
        self.form = Form([Field("target", "Ping", value="", width=30, hint="an address or name"),
                          Field("all", "Run all checks", "button"), Field("ping", "Ping", "button"),
                          Field("neigh", "Neighbours", "button")])

    def act(self, a: str) -> None:
        if self.running:
            return
        if a == "all":
            self._bg(self._all)
        elif a == "ping":
            t = self.form.get("target").value.strip()
            if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", t or ""):
                self.msg = (RED_T, "Type an address or a name to ping.")
                return
            self._bg(lambda: self._ping_one(t))
        elif a == "neigh":
            self._bg(self._neigh)

    def _bg(self, fn) -> None:
        self.lines, self.msg, self.running = [], (DIM, "Working..."), True

        def run():
            try:
                fn()
                self.msg = None
            except Exception as e:
                self.msg = (RED_T, _err(e))
            self.running = False
            self.app.dirty = True
        threading.Thread(target=run, daemon=True).start()

    def _add(self, ok: bool | None, label: str, result: str) -> None:
        self.lines.append((GREEN_T if ok else (AMBER_T if ok is None else RED_T), label, result))
        self.app.dirty = True

    def _all(self) -> None:
        n = _try(self.src.network, {}) or {}
        iface = n.get("iface")
        link = _try(lambda: _link(iface), {}) if iface else {}
        self._add(bool(link.get("link")), f"Link on {iface or '?'}",
                  ("up" + (f", {link['speed']}" if link.get("speed") else "")) if link.get("link") else "no link")
        gw = n.get("gateway")
        if gw:
            self._add(*_ping(gw, f"Gateway {gw}"))
        for d in (n.get("dns") or [])[:3]:
            ms = dns_query(d, "deb.debian.org")
            self._add(ms is not None, f"DNS server {d}", f"answers in {ms:.0f} ms" if ms is not None else "no answer")
        try:
            t0 = time.monotonic()
            socket.getaddrinfo("deb.debian.org", 443, type=socket.SOCK_STREAM)
            self._add(True, "Names (deb.debian.org)", f"found in {(time.monotonic() - t0) * 1000:.0f} ms")
        except OSError as e:
            self._add(False, "Names (deb.debian.org)", str(e)[:60])
        for host, label in (("deb.debian.org", "Internet (HTTPS)"), ("github.com", "Updates (github.com)")):
            self._add(*_https(host, label))

    def _ping_one(self, t: str) -> None:
        self._add(*_ping(t, t, count=4))

    def _neigh(self) -> None:
        n = _try(self.src.network, {}) or {}
        rows = self.src.neighbours(n.get("iface"))
        if not rows:
            self._add(None, "Neighbours", "none seen yet")
        for r in rows:
            ok = None if r["state"] in ("STALE", "DELAY", "PROBE") else r["state"] not in ("FAILED", "INCOMPLETE")
            self._add(ok, r["ip"], f"{r['mac'] or '-':<18} {r['state'].lower()}")

    def body(self, gr, x, y, w, h, focused):
        y = self.form.draw(gr, x, y, w, focused)
        for col, label, result in self.lines[: max(0, h - y - 1)]:
            gr.text(x, y, g("dot"), col)
            gr.text(x + 2, y, label, TEXT, maxw=min(28, w - 2))
            gr.text(x + 31, y, result, col if col != GREEN_T else DIM, maxw=max(0, w - 31))
            y += 1
        return y + 1


def _ping(host: str, label: str, count: int = 3) -> tuple[bool, str, str]:
    try:
        r = subprocess.run(["ping", "-n", "-c", str(count), "-W", "1", "--", host], capture_output=True, text=True,
                           timeout=count * 2 + 5)
    except (OSError, subprocess.SubprocessError) as e:
        return False, label, str(e)[:60]
    m = re.search(r"(\d+) received", r.stdout)
    avg = re.search(r"= [\d.]+/([\d.]+)/", r.stdout)
    got = int(m.group(1)) if m else 0
    if got:
        return got == count, label, f"{got} of {count} answered" + (f", {float(avg.group(1)):.1f} ms" if avg else "")
    return False, label, "no answer" if r.returncode == 1 else (r.stderr.strip().splitlines() or ["no answer"])[-1][:60]


def dns_query(server: str, name: str, timeout: float = 2.0) -> float | None:
    """Ask one DNS server for name's address; ms taken, or None without an answer."""
    qid = int.from_bytes(os.urandom(2), "big")
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t0 = time.monotonic()
        try:
            s.sendto(q, (server, 53))
            while True:
                data = s.recv(1500)
                if len(data) >= 4 and struct.unpack(">H", data[:2])[0] == qid:
                    return (time.monotonic() - t0) * 1000 if data[3] & 0x0F in (0, 3) else None
        except OSError:
            return None


def _https(host: str, label: str) -> tuple[bool, str, str]:
    import ssl
    import urllib.error
    import urllib.request
    t0 = time.monotonic()
    try:   # certificates checked as always
        req = urllib.request.Request(f"https://{host}/", method="HEAD", headers={"User-Agent": "webfilter-console"})
        with urllib.request.urlopen(req, timeout=8, context=ssl.create_default_context()) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception as e:
        return False, label, (str(getattr(e, "reason", "") or e))[:60]
    return True, label, f"reached in {(time.monotonic() - t0) * 1000:.0f} ms" + ("" if code < 400 else f" (HTTP {code})")


class WebPage(Page):
    title = "Web interface"
    intro = "Where to manage the filter from, and who may open it"

    def load(self) -> None:
        self.msg = None
        try:
            self.w = self.src.web()
        except Exception as e:
            self.w = {}
            self.msg = (RED_T, _err(e))
        fields = []
        if self.w.get("allow"):
            fields.append(Field("all", "Let any address open it", "button"))
        fields.append(Field("restart", "Restart the web interface", "button"))
        self.form = Form(fields)

    def act(self, a: str) -> None:
        if a == "all":
            self.src.web_allow_all()
            self.load()
            self.msg = (GREEN_T, "Done: any address on the network can open the web interface again.")
        elif a == "restart":
            self.src.restart("wsa-web")
            self.msg = (GREEN_T, "Restarted.")

    def body(self, gr, x, y, w, h, focused):
        st = self.app.status or {}
        for i, u in enumerate(st.get("urls") or ["(no address yet)"]):
            gr.text(x, y, "Address" if i == 0 else "", DIM)
            gr.text(x + 14, y, u, BLUE)
            y += 1
        gr.text(x, y, "Port", DIM)
        gr.text(x + 14, y, str(self.w.get("port", "")), TEXT)
        p = self.w.get("pending")
        if p:
            gr.text(x + 22, y, f"changing to {p.get('port')}: keep it from the web interface", AMBER_T, maxw=w - 22)
        y += 1
        allow = self.w.get("allow") or []
        gr.text(x, y, "Who may open", DIM)
        gr.text(x + 14, y, ", ".join(allow) if allow else "Any address", AMBER_T if allow else TEXT, maxw=w - 14)
        y += 1
        fp = st.get("fingerprint") or ""
        if fp:
            gr.text(x, y, "Certificate", DIM)
            for line in fp_lines(fp, w - 14):
                gr.text(x + 14, y, line, TEXT)
                y += 1
        if allow:
            y += 1
            for line in wrap("Only these addresses can open it. If you are locked out, let any address open it, then "
                             "set the list again in Settings, Web interface.", w):
                gr.text(x, y, line, DIM)
                y += 1
        return self.form.draw(gr, x, y + 1, w, focused)


class PasswordPage(Page):
    title = "Admin password"
    intro = "Set a new password for an administrator on this box"

    def load(self) -> None:
        self.msg = None
        try:
            self.accts = self.src.accounts()
        except Exception as e:
            self.accts = []
            self.msg = (RED_T, _err(e))
        names = [a["user"] for a in self.accts]
        cur = self.src.user.removesuffix(USER_SUFFIX)
        fields = [Field("user", "Account", "choice", value=cur if cur in names else (names[0] if names else ""),
                        options=[(n, n) for n in names]),
                  Field("pw1", "New password", "secret", width=30), Field("pw2", "Again", "secret", width=30),
                  Field("set", "Set password", "button")]
        if any(a.get("totp") for a in self.accts):
            fields.append(Field("totp", "Turn off two-step sign-in", "button"))
        self.form = Form(fields)

    def act(self, a: str) -> None:
        f = self.form
        user = f.get("user").value
        if a == "set":
            p1, p2 = f.get("pw1").value, f.get("pw2").value
            if len(p1) < 8:
                raise Refused("Use at least 8 characters.")
            if p1 != p2:
                raise Refused("The two passwords are not the same.")
            self.src.set_password(user, p1)
            f.get("pw1").value = f.get("pw2").value = ""
            self.msg = (GREEN_T, f"Password set for {user}. It works in the web interface straight away.")
        elif a == "totp":
            acct = next((x for x in self.accts if x["user"] == user), {})
            if not acct.get("totp"):
                raise Refused(f"{user} does not use two-step sign-in.")
            self.src.totp_off(user)
            acct["totp"] = False
            self.msg = (GREEN_T, f"Two-step sign-in is off for {user}: they can set it up again after signing in.")

    def body(self, gr, x, y, w, h, focused):
        y = self.form.draw(gr, x, y, w, focused, label_w=15)
        acct = next((a for a in self.accts if a["user"] == self.form.get("user").value), None) if self.accts else None
        if acct and acct.get("totp"):
            gr.text(x, y, f"{acct['user']} uses two-step sign-in (a code from a phone).", DIM, maxw=w)
            y += 2
        return y


class ServicesPage(Page):
    title = "Services"
    intro = "The programs that make up the filter"

    def load(self) -> None:
        self.msg = None
        try:
            self.sv = self.src.services()
        except Exception as e:
            self.sv = {}
            self.msg = (RED_T, _err(e))
        self.form = Form([Field("svc:" + k, SERVICE_NAMES.get(k, k), "button") for k in self.sv] +
                         [Field("all", "Restart them all", "button")])

    def act(self, a: str) -> None:
        if a.startswith("svc:"):
            u = a[4:]
            self.src.restart(u)
            self.msg = (GREEN_T, f"{SERVICE_NAMES.get(u, u)} restarted.")
        elif a == "all":
            for u in self.sv:
                if u == "wsa-ids" and self.sv[u] != "active":
                    continue
                self.src.restart(u)
            self.msg = (GREEN_T, "All restarted.")
        self.app.later(2, self._refresh)

    def _refresh(self) -> None:
        m, foc = self.msg, self.form.focus
        self.load()
        self.msg, self.form.focus = m, foc

    def body(self, gr, x, y, w, h, focused):
        names = list(self.sv)
        for i, k in enumerate(names):
            on = focused and self.form.focus == i
            st = self.sv[k]
            col = GREEN_T if st == "active" else (DIM if st in ("inactive",) else
                                                   AMBER_T if st in ("activating", "reloading") else RED_T)
            word = {"active": "Running", "inactive": "Off", "failed": "Failed"}.get(st, st.capitalize())
            if on:
                gr.text(x - 2, y, g("bar"), TEAL_T)
            gr.text(x, y, f"  {SERVICE_NAMES.get(k, k):<22}", BG if on else TEXT, TEAL if on else None)
            gr.text(x + 26, y, g("dot") + " " + word, col)
            gr.text(x + 40, y, k, DIM, maxw=max(0, w - 40))
            y += 1
        y += 1
        last = len(names)
        on = focused and self.form.focus == last
        gr.text(x, y, "  Restart them all  ", BG if on else TEXT, TEAL if on else FIELD)
        y += 2
        gr.text(x, y, "Enter restarts the one chosen.", DIM)
        return y + 2


class PowerPage(Page):
    title = "Restart or shut down"
    intro = "Restart or turn off the whole box"

    def load(self) -> None:
        self.msg = None
        self.armed: tuple[str, float] | None = None
        self.form = Form([Field("restart", "Restart the box", "button"), Field("poweroff", "Shut down", "button")])

    def act(self, a: str) -> None:
        if self.armed and self.armed[0] == a and time.monotonic() < self.armed[1]:
            self.src.power(a)
            self.msg = (AMBER_T, "Restarting..." if a == "restart" else "Shutting down...")
            self.armed = None
            return
        self.armed = (a, time.monotonic() + 8)
        self.msg = (AMBER_T, f"Press Enter again to {'restart' if a == 'restart' else 'shut down'}.")

    def body(self, gr, x, y, w, h, focused):
        y = self.form.draw(gr, x, y, w, focused)
        for line in wrap("While the box is off or starting, the bypass relays (if fitted) keep the network "
                         "running, unfiltered.", w):
            gr.text(x, y, line, DIM)
            y += 1
        return y + 1


class ShellPage(Page):
    title = "Shell"
    intro = "A root command line on this box"

    def load(self) -> None:
        self.msg = None
        self.form = Form([Field("shell", "Open the shell", "button")])

    def act(self, a: str) -> None:
        self.app.run_shell()

    def body(self, gr, x, y, w, h, focused):
        y = self.form.draw(gr, x, y, w, focused)
        for line in wrap("Type exit to come back here. For support work: changes made by hand are not checked "
                         "or undone like the ones made from the menu.", w):
            gr.text(x, y, line, DIM)
            y += 1
        return y + 1


PAGES = [NetworkPage, TestPage, WebPage, PasswordPage, ServicesPage, PowerPage, ShellPage]


# ---- the screens ----
LEVEL_COLOUR = {"critical": RED_T, "serious": AMBER_T, "warning": AMBER_T}
WAYS = {"filter": ("Through the filter", GREEN_T), "relays": ("Bypassed by the relays", AMBER_T),
        "unfiltered": ("Passing unfiltered", AMBER_T), "nolink": ("No link on the bridge", RED_T),
        "none": ("Bridge not set up", DIM)}
MODES = {"gateway": ("Gateway on a stick", GREEN_T), "dns": ("DNS server only", GREEN_T),
         "watch": ("Watching only (not filtering)", AMBER_T)}


class App:
    IDLE = 600   # seconds in the menu without a key: back to the status screen, signed out
    TRIES, LOCK = 5, 60

    def __init__(self, src: Source, w: int = 100, h: int = 30):
        self.src = src
        self.w, self.h = w, h
        self.screen = "status"
        self.status: dict | None = None
        self.status_at = 0.0
        self.pages = [P(self) for P in PAGES]
        self.nav = 0
        self.in_page = False
        self.dirty = True
        self.last_key = time.monotonic()
        self.fails: list[float] = []
        self.locked_until = 0.0
        self._later: list[tuple[float, object]] = []
        self.signin = self._signin_form()
        self.signin_msg: tuple[int, str] | None = None
        self.shell_req = False

    # helpers
    def later(self, secs: float, fn) -> None:
        self._later.append((time.monotonic() + secs, fn))

    def run_shell(self) -> None:
        self.shell_req = True

    def _signin_form(self) -> Form:
        return Form([Field("user", "Account", value="root", width=26), Field("pw", "Password", "secret", width=26),
                     Field("go", "Sign in", "button"), Field("back", "Back", "button")])

    def refresh(self, force: bool = False) -> None:
        if force or time.monotonic() - self.status_at > 10 or self.status is None:
            self.status = _try(self.src.status, self.status) or {}
            self.status_at = time.monotonic()
            self.dirty = True

    def tick(self) -> None:
        now = time.monotonic()
        for item in [x for x in self._later if x[0] <= now]:
            self._later.remove(item)
            _try(item[1])
            self.dirty = True
        if self.screen == "menu":
            self.pages[self.nav].tick()
            if now - self.last_key > self.IDLE:
                self.sign_out()
        elif self.screen == "signin" and now - self.last_key > 120:
            self.sign_out()
        self.refresh()

    def sign_out(self) -> None:
        if self.screen == "menu":
            self.src.audit("console", what="signed out")
        self.screen, self.in_page = "status", False
        self.src.user = "root"
        self.signin = self._signin_form()
        self.signin_msg = None
        self.dirty = True

    # keys
    def key(self, k: str) -> None:
        self.last_key = time.monotonic()
        self.dirty = True
        if self.screen == "status":
            if k in ("enter", " "):
                self.screen = "signin"
                self.signin = self._signin_form()
                self.signin.focus = 1
                self.signin_msg = None
            return
        if self.screen == "signin":
            if k == "esc":
                self.sign_out()
                return
            a = "go" if k == "enter" and self.signin.current().key == "pw" else self.signin.key(k)
            if a == "back":
                self.sign_out()
            elif a == "go":
                self._try_sign_in()
            return
        # menu
        page = self.pages[self.nav]
        if not self.in_page:
            if k in ("up", "btab"):
                self.nav = (self.nav - 1) % len(self.pages)
                self.pages[self.nav].load()
            elif k in ("down", "tab"):
                self.nav = (self.nav + 1) % len(self.pages)
                self.pages[self.nav].load()
            elif k in ("enter", "right", " "):
                if page.form.fields:
                    self.in_page = True
            elif k == "esc":
                self.sign_out()
            return
        if k == "esc" or (k == "left" and page.form.current().kind not in ("choice",) and
                          page.form.current().kind not in ("text", "secret")):
            self.in_page = False
            return
        page.key(k)
        if not page.form.fields:
            self.in_page = False

    def _try_sign_in(self) -> None:
        now = time.monotonic()
        if now < self.locked_until:
            self.signin.get("pw").value = ""
            self.signin_msg = (RED_T, f"Too many wrong passwords: try again in {int(self.locked_until - now) + 1} s.")
            return
        user, pw = self.signin.get("user").value.strip(), self.signin.get("pw").value
        ok = _try(lambda: self.src.sign_in(user, pw), False)
        self.signin.get("pw").value = ""
        if ok:
            self.fails.clear()
            self.screen, self.nav, self.in_page = "menu", 0, False
            self.src.audit("console", what="signed in")
            for p in self.pages:
                p.msg = None
            self.pages[0].load()
            return
        self.fails = [t for t in self.fails if now - t < 900] + [now]
        if len(self.fails) >= self.TRIES:
            self.locked_until = now + self.LOCK * (len(self.fails) - self.TRIES + 1)
        self.signin_msg = (RED_T, "That account and password did not work. An administrator of this box "
                                  "(root, or in the wsa-admin or sudo group) can sign in.")
        time.sleep(0 if isinstance(self.src, SampleSource) else 1.5)

    # drawing
    def draw(self) -> Grid:
        gr = Grid(self.w, self.h)
        st = self.status or {}
        self._bar(gr, 0, [("  ", TEXT), (g("logo") + " ", TEAL_T), ("Cairnstone", WHITE), (" Web Filter", TEXT)] +
                  ([("   /  Console", DIM)] if self.screen != "status" else []),
                  [(("version " + st["version"]) if self.screen == "status" and st.get("version") else
                    self.src.user.removesuffix(USER_SUFFIX) if self.screen == "menu" else "", DIM)])
        if self.screen == "status":
            self._status(gr, st)
            keys = [("Enter", "menu"), ("Alt+F2", "shell login")]
        elif self.screen == "signin":
            self._signin(gr)
            keys = [("Tab", "next field"), ("Enter", "sign in"), ("Esc", "back")]
        else:
            self._menu(gr)
            keys = ([(g("updown"), "choose"), ("Enter", "open"), ("Esc", "sign out")] if not self.in_page else
                    [("Tab", "next field"), ("Enter", "choose"), ("Esc", "back to the list")])
        segs = []
        for k, what in keys:
            segs += [(k, TEAL_T), ("  " + what + "      ", DIM)]
        self._bar(gr, self.h - 1, [("  ", TEXT)] + segs, [(time.strftime("%a %-d %b  %H:%M"), DIM)])
        return gr

    def _bar(self, gr: Grid, y: int, left, right) -> None:
        gr.fill(0, y, self.w, 1, PANEL)
        gr.segs(0, y, left)
        rw = sum(len(t) for t, _ in right)
        gr.segs(self.w - rw - 2, y, right)

    def _content(self) -> tuple[int, int]:
        cw = min(self.w - 6, 98)
        return (self.w - cw) // 2, cw

    def _status(self, gr: Grid, st: dict) -> None:
        x, cw = self._content()
        need = 21
        y = 2 + max(0, (self.h - 2 - need) // 3)
        gr.text(x, y, "Manage this filter from a browser on your network", DIM)
        y += 2
        urls = st.get("urls") or []
        if urls:
            u = f"   {urls[0]}   "
            gr.text(x, y, u, BG, TEAL)
            if len(urls) > 1:
                if x + len(u) + 6 + len(urls[1]) <= x + cw:
                    gr.segs(x + len(u) + 3, y, [("or  ", DIM), (urls[1], BLUE)])
                else:
                    y += 1
                    gr.segs(x, y, [("or  ", DIM), (urls[1], BLUE)])
        else:
            gr.text(x, y, " No address yet: check the cable on the management port ", BG, AMBER)
        y += 2
        fp = st.get("fingerprint") or ""
        if fp:
            gr.text(x, y, "Certificate (SHA-256)", DIM)
            for line in fp_lines(fp, cw - 24):
                gr.text(x + 24, y, line, TEXT)
                y += 1
            y += 1
        else:
            y += 1
        # the two panels
        narrow = cw < 90          # an 80-column screen: less padding, shorter words
        gap = 2 if narrow else 4
        pw = (cw - gap) // 2
        m, f = st.get("mgmt") or {}, st.get("filter") or {}
        dot = g("dot") + " "
        link = ([(dot + (m.get("speed") or "link"), GREEN_T)] if m.get("link") else
                [(dot + "no link", RED_T)] if m.get("link") is False else [])
        mode = {"dhcp": "DHCP", "static": "fixed"}.get(m.get("mode"), "")
        left = [("Port", [(m.get("iface") or "not known", WHITE), ("   ", TEXT)] + link),
                ("Address", [(m.get("address") or "none", WHITE), ("   " + mode, DIM)]),
                ("Gateway", [(m.get("gateway") or "none", WHITE)]),
                ("DNS", [("  ".join(m.get("dns") or []) or "none", WHITE)]),
                ("Name", [(m.get("name") or "", WHITE)])]
        conn = f.get("mode") or "inline"
        if conn in MODES:
            traffic = MODES[conn]
        else:
            traffic = WAYS.get(f.get("way") or "", ("Not known", DIM))
            if f.get("unconfirmed"):
                traffic = ("On trial: keep it in the web interface", AMBER_T)
        bypass = (("Hardware" + (", ready" if narrow else " bypass ready"), GREEN_T) if f.get("hardware_bypass") else
                  ("Software fail-open", DIM)) if conn == "inline" else ("Not used", DIM)
        ids = f.get("ids")
        right = [("Filtering", [(" Running ", BG, GREEN)] if f.get("running") else [(" Stopped ", BG, RED)]),
                 ("Traffic", [(dot + traffic[0], traffic[1])]),
                 ("Bypass", [(dot + bypass[0], bypass[1])]),
                 ("Intrusions", [(dot + "Watching", GREEN_T)] if ids == "active" else [(dot + "Off", DIM)])]
        pad = 2 if narrow else 3
        ph = self._panel(gr, x, y, pw, "MANAGEMENT", left, pad=pad)
        self._panel(gr, x + pw + gap, y, pw, "FILTER", right, min_rows=len(left), pad=pad)
        y += ph + 1
        probs = st.get("problems") or []
        room = max(0, min(3, self.h - 2 - y))
        shown = probs if len(probs) <= room else probs[:max(0, room - 1)]
        for p in shown:
            col = LEVEL_COLOUR.get(p.get("level"), AMBER_T)
            gr.text(x, y, " ! ", BG, RED if col == RED_T else AMBER)
            gr.text(x + 5, y, p.get("title", ""), col, maxw=cw - 5)
            y += 1
        if len(shown) < len(probs) and room:
            gr.text(x + 5, y, f"and {len(probs) - len(shown)} more: see the web interface", DIM)

    def _panel(self, gr: Grid, x: int, y: int, w: int, title: str, rows, min_rows: int = 0, pad: int = 3) -> int:
        n = max(len(rows), min_rows)
        h = n + 4
        gr.fill(x, y, w, h, PANEL)
        gr.text(x + pad, y + 1, title, TEAL_T)
        lw = max(len(lab) for lab, _ in rows) + pad
        for i, (lab, segs) in enumerate(rows):
            gr.text(x + pad, y + 3 + i, lab, DIM)
            gr.segs(x + pad + lw, y + 3 + i, segs, maxw=w - pad - 1 - lw)
        return h

    def _signin(self, gr: Grid) -> None:
        pw_, ph = min(64, self.w - 4), 14
        x, y = (self.w - pw_) // 2, max(2, (self.h - ph) // 2 - 1)
        gr.fill(x, y, pw_, ph, PANEL)
        gr.text(x + 4, y + 1, "SIGN IN", TEAL_T)
        gr.text(x + 4, y + 2, "An administrator of this box", DIM)
        self.signin.draw(gr, x + 4, y + 4, pw_ - 8, True)
        if self.signin_msg:
            for i, line in enumerate(wrap(self.signin_msg[1], pw_ - 8)[:3]):
                gr.text(x + 4, y + 10 + i, line, self.signin_msg[0])

    def _menu(self, gr: Grid) -> None:
        x, cw = self._content()
        y = 2
        nw = 28
        h = self.h - 4
        gr.fill(x, y, nw, len(self.pages) * 2 + 1, PANEL)
        for i, p in enumerate(self.pages):
            yy = y + 1 + i * 2
            if i == self.nav:
                gr.text(x, yy, " " + g("bar") + " ", TEAL_T if not self.in_page else DIM)
                gr.text(x + 3, yy, f"{p.title:<{nw - 3}}", BG if not self.in_page else WHITE,
                        TEAL if not self.in_page else FIELD)
            else:
                gr.text(x + 3, yy, p.title, TEXT)
        px, pw_ = x + nw + 3, cw - nw - 3
        gr.fill(px, y, pw_, h, PANEL)
        self.pages[self.nav].draw(gr, px + 4, y + 1, pw_ - 8, y + h - 1, self.in_page)


# ---- the terminal ----
KEYS = {"\x1b[A": "up", "\x1b[B": "down", "\x1b[C": "right", "\x1b[D": "left", "\x1b[Z": "btab",
        "\x1bOA": "up", "\x1bOB": "down", "\x1bOC": "right", "\x1bOD": "left",
        "\x1b[3~": "delete", "\x1b[H": "home", "\x1b[F": "end", "\x1b[1~": "home", "\x1b[4~": "end",
        "\x1b[5~": "pgup", "\x1b[6~": "pgdn", "\r": "enter", "\n": "enter", "\t": "tab", "\x7f": "backspace",
        "\x08": "backspace"}


def parse_keys(data: str) -> list[str]:
    out, i = [], 0
    while i < len(data):
        if data[i] == "\x1b":
            for seq in sorted((s for s in KEYS if s.startswith("\x1b")), key=len, reverse=True):
                if data.startswith(seq, i):
                    out.append(KEYS[seq])
                    i += len(seq)
                    break
            else:
                m = re.match(r"\x1b(\[[0-9;]*[~A-Za-z]|\[\[[A-E]|O[A-Za-z])", data[i:])
                if m:   # a key this screen does not use (function keys and the like)
                    i += len(m.group(0))
                else:
                    out.append("esc")
                    i += 1
            continue
        ch = data[i]
        out.append(KEYS.get(ch, ch))
        i += 1
    return [k for k in out if k in KEYS.values() or k == "esc" or (len(k) == 1 and k.isprintable())]


FONTS = "/usr/share/consolefonts"


def pick_font(fb_w: int, fb_h: int) -> str | None:
    """The biggest Terminus that still gives at least 100 x 30 characters (else 80 x 25). A 256-character font
    (Lat15): with 512 characters the console gives up one colour bit, and only 8 text colours are left."""
    sizes = [(32, 16), (28, 14), (24, 12), (22, 11), (20, 10), (16, 8)]
    for need_w, need_h in ((100, 30), (80, 25)):
        for ch, cw in sizes:
            if fb_w // cw >= need_w and fb_h // ch >= need_h:
                name = "Lat15-Terminus16.psf.gz" if ch == 16 else f"Lat15-Terminus{ch}x{cw}.psf.gz"
                return os.path.join(FONTS, name)
    return None


class Terminal:
    def __init__(self):
        import termios
        import tty
        self.termios, self.tty = termios, tty
        self.fd = sys.stdin.fileno()
        self.linux = os.environ.get("TERM") == "linux"
        self.saved = termios.tcgetattr(self.fd)

    def start(self) -> None:
        global FANCY
        if self.linux:
            FANCY = self._font()
            self.out("".join(f"\x1b]P{i:X}{h}" for i, h in enumerate(HEX)))
        else:   # a terminal program (over SSH): its own font and colours, in 24-bit colour
            FANCY = True
        self.tty.setraw(self.fd)
        self.out("\x1b[?25l\x1b[?7l\x1b[0m\x1b[2J")

    def _font(self) -> bool:
        try:
            with open("/sys/class/graphics/fb0/virtual_size") as f:
                w, h = (int(v) for v in f.read().strip().split(","))
        except (OSError, ValueError):
            return False
        font = pick_font(w, h)
        if not font or not os.path.exists(font):
            return False
        try:
            return subprocess.run(["setfont", "-C", os.ttyname(self.fd), font], capture_output=True,
                                  timeout=10).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def stop(self) -> None:
        self.termios.tcsetattr(self.fd, self.termios.TCSADRAIN, self.saved)
        self.out("\x1b[0m\x1b[?7h\x1b[?25h\x1b[2J\x1b[H")

    def size(self) -> tuple[int, int]:
        s = os.get_terminal_size(self.fd)
        return s.columns, s.lines

    def out(self, s: str) -> None:
        b = s.encode()
        while b:
            n = os.write(sys.stdout.fileno(), b)
            b = b[n:]

    def read(self, timeout: float) -> list[str]:
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return []
        data = os.read(self.fd, 256).decode("utf-8", "ignore")
        if data == "\x1b":   # a lone Esc, or the start of a sequence still on its way
            r, _, _ = select.select([self.fd], [], [], 0.05)
            if r:
                data += os.read(self.fd, 256).decode("utf-8", "ignore")
        return parse_keys(data)


def _code_time() -> float:
    try:
        return max(os.stat(os.path.join(os.path.dirname(__file__), n)).st_mtime
                   for n in os.listdir(os.path.dirname(__file__)) if n.endswith(".py"))
    except OSError:
        return 0.0


def run(src: Source) -> None:
    term = Terminal()
    term.start()
    app = App(src)
    last_frame, last_full = "", 0.0
    code = _code_time()
    try:
        while True:
            if app.screen == "status" and now_every(app, 10) and _code_time() != code:
                return   # an update put new code in place: the service starts it again (Restart=always)
            w, h = term.size()
            if (w, h) != (app.w, app.h):
                app.w, app.h = max(w, 40), max(h, 12)
                app.dirty = True
            app.tick()
            now = time.monotonic()
            # drawn every second (countdowns, the clock), sent when it changed, and every 5 seconds anyway: kernel
            # messages can land on the screen
            frame = app.draw().ansi(truecolor=not term.linux)
            if frame != last_frame or now - last_full > 5:
                term.out(frame)
                last_frame, last_full = frame, now
            app.dirty = False
            for k in term.read(1.0):
                app.key(k)
            if app.shell_req:
                app.shell_req = False
                shell(term, app)
    finally:
        term.stop()


def now_every(app: App, secs: float) -> bool:
    t = time.monotonic()
    if t - getattr(app, "_every", 0.0) >= secs:
        app._every = t
        return True
    return False


def shell(term: Terminal, app: App) -> None:
    app.src.audit("console", what="shell opened")
    term.termios.tcsetattr(term.fd, term.termios.TCSADRAIN, term.saved)
    term.out("\x1b[0m\x1b[?7h\x1b[?25h\x1b[2J\x1b[H"
             "Cairnstone Web Filter: root shell. Type exit to go back to the console.\r\n\r\n")
    env = {"HOME": "/root", "USER": "root", "LOGNAME": "root", "SHELL": "/bin/bash", "TERM": os.environ.get("TERM", "linux"),
           "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": os.environ.get("LANG", "C.UTF-8")}
    try:
        subprocess.run(["/bin/bash", "-l"], env=env, cwd="/root" if os.path.isdir("/root") else "/")
    except OSError as e:
        term.out(f"Could not start the shell: {e}\r\n")
        time.sleep(3)
    term.tty.setraw(term.fd)
    term.out("\x1b[?25l\x1b[?7l\x1b[0m\x1b[2J")
    app.last_key = time.monotonic()
    app.dirty = True


def snapshot(screen: str, data: dict, w: int, h: int) -> Grid:
    """One screen from sample data: status, signin, signin-failed, or a page (network, network-trial, test, web,
    password, services, power, shell)."""
    src = SampleSource(data)
    app = App(src, w, h)
    app.refresh(force=True)
    if screen == "status":
        return app.draw()
    app.key("enter")
    if screen.startswith("signin"):
        if screen == "signin-failed":
            app.signin.get("pw").value = "wrong"
            app.key("enter")
        else:
            app.signin.get("pw").value = "secret12"
        return app.draw()
    app.signin.get("pw").value = data.get("login", ["root", "root"])[1]
    app.key("enter")
    names = {"network": 0, "network-trial": 0, "test": 1, "web": 2, "password": 3, "services": 4, "power": 5, "shell": 6}
    for _ in range(names[screen.split(":")[0]]):
        app.key("down")
    app.key("enter")
    page = app.pages[app.nav]
    if screen == "network-trial":
        page.form.get("mode").value = "static"
        page.act("changed:mode")
        page.form.get("address").value = "192.0.2.20/24"
        page.act("save")
        app.in_page = True
    if screen == "test":
        page.lines = [(GREEN_T, f"Link on {data['network']['iface']}", "up, 1 Gb/s"),
                      (GREEN_T, f"Gateway {data['network']['gateway']}", "3 of 3 answered, 0.4 ms"),
                      (GREEN_T, f"DNS server {data['network']['dns'][0]}", "answers in 2 ms"),
                      (RED_T, f"DNS server {data['network']['dns'][1]}", "no answer"),
                      (GREEN_T, "Names (deb.debian.org)", "found in 3 ms"),
                      (GREEN_T, "Internet (HTTPS)", "reached in 84 ms"),
                      (GREEN_T, "Updates (github.com)", "reached in 121 ms")]
        page.form.focus = 1
    if screen == "password":
        page.form.get("pw1").value = "a-new-password"
        page.form.focus = 2
    return app.draw()


def main(argv: list[str]) -> int:
    if "--html" in argv:
        i = argv.index("--html")
        screen = argv[i + 1]
        with open(argv[argv.index("--data") + 1]) as f:
            data = json.load(f)
        w, h = (int(v) for v in (argv[argv.index("--size") + 1] if "--size" in argv else "100x30").split("x"))
        sys.stdout.write(snapshot(screen, data, w, h).html())
        return 0
    if not sys.stdin.isatty():
        print("wsa-console: run on a terminal (the box's screen runs it on tty1).", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("wsa-console: run as root.", file=sys.stderr)
        return 2
    while True:
        try:
            run(Source())
            return 0
        except KeyboardInterrupt:
            return 0
        except Exception:
            try:
                with open("/var/log/wsa/console.log", "a") as f:
                    f.write(time.strftime("%F %T ") + traceback.format_exc() + "\n")
            except OSError:
                pass
            time.sleep(2)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
