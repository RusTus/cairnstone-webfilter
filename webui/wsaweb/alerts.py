"""Alerts by email and webhook: the same alerts the wall screen shows, sent when they first appear.

Every EVERY seconds the wall feed is read; alerts at or above the chosen level that were not there before are sent
together in one message (email, a webhook, or both). Problems with the box itself (a service down, traffic passing
unfiltered) also send a "resolved" message when they clear, if wanted. Alerts already showing when sending is
turned on are not sent. At most MAX_PER_HOUR messages an hour; what does not fit is summed up in the next one.
Settings (with the mail password) are kept root-only in CONF and the password is never sent back to the browser.
Certificates are always checked: email over STARTTLS or TLS, webhooks over HTTPS only.
"""
import json
import os
import re
import smtplib
import socket
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .auth import STATE_DIR, current_user, session_role

CONF = os.environ.get("WSA_ALERTS_CONF", "/etc/wsa/alerts.json")
STATE = os.path.join(STATE_DIR, "alerts-sent.json")
EVERY = float(os.environ.get("WSA_ALERTS_EVERY", "60"))
CA = os.environ.get("WSA_ALERTS_CA") or None  # tests: trust a stand-in server's certificate (still verified)
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
LEVELS = ("critical", "serious", "warning", "info")
FORMATS = ("slack", "discord", "json")
SECURITY = ("starttls", "tls", "none")
MAX_PER_HOUR = 12
MAX_LINES = 20
EMAIL = re.compile(r"^[^@\s\"'<>,;]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")
HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
LABELS = {"malware": "Malware", "phishing": "Phishing", "cryptojacking": "Cryptojacking", "threats": "Threat",
          "adult": "Adult site", "vpn": "VPN", "doh": "Encrypted DNS", "gambling": "Gambling"}

router = APIRouter(prefix="/api/alerts")
_LOCK = threading.Lock()
_last: dict = {"time": 0, "ok": None, "error": None, "sent": 0}


# ---- settings ----
def _defaults() -> dict:
    return {"level": "critical", "resolved": True,
            "email": {"enabled": False, "host": "", "port": 587, "security": "starttls", "user": "", "password": "",
                      "sender": "", "to": []},
            "webhook": {"enabled": False, "url": "", "format": "slack"}}


def load() -> dict:
    d = _defaults()
    try:
        with open(CONF) as f:
            got = json.load(f)
        if isinstance(got, dict):
            for k in ("level", "resolved"):
                if k in got:
                    d[k] = got[k]
            for part in ("email", "webhook"):
                if isinstance(got.get(part), dict):
                    d[part].update({k: v for k, v in got[part].items() if k in d[part]})
    except (OSError, ValueError):
        pass
    return d


def _save(d: dict) -> None:
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CONF), prefix=".alerts-")
    with os.fdopen(fd, "w") as f:  # 0600: the mail password is in here
        json.dump(d, f, indent=1)
    os.replace(tmp, CONF)


def _public(d: dict) -> dict:
    e = {k: v for k, v in d["email"].items() if k != "password"}
    e["has_password"] = bool(d["email"]["password"])
    return {"level": d["level"], "resolved": d["resolved"], "email": e, "webhook": d["webhook"],
            "last": dict(_last)}


def _audit(user: str, what: str, **extra) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": "alerts", "what": what, **extra}) + "\n")
    except OSError:
        pass


# ---- what an alert says ----
def _every(secs: int) -> str:
    return f"{round(secs / 60)} minutes" if secs >= 90 else f"{secs} seconds"


def others_text(a: dict) -> str:
    """The outside side of an intrusion row: the newest address and how many others ("203.0.113.9 and 2 other
    addresses, 2 in 203.0.113.0/24"), never one address as if it were the only one."""
    total = a.get("others_total") or (1 if a.get("other") else 0)
    out = str(a.get("other") or "?")
    if total > 1:
        out += f" and {total - 1} other address{'es' if total > 2 else ''}"
        nets = a.get("others_nets") or []
        if nets:
            out += ", " + ", ".join(f"{x['count']} in {x['net']}" for x in nets[:2])
    if a.get("others_new"):
        out += f"; {a['others_new']} new since marked handled"
    return out


def describe(a: dict) -> str:
    who = a.get("name") or a.get("device") or "a device"
    if a.get("device") and a.get("name") and a["name"] != a["device"]:
        who = f"{a['name']} ({a['device']})"
    if a.get("user"):
        who += f", {a['user']}"
    if a.get("via"):   # lookups a domain controller made for others (via.py)
        r = a.get("via_name") or a["via"]
        more = (a.get("dnslog_total") or 1) - 1
        who += (f", via {r} (from DNS log{f', +{more} more' if more > 0 else ''})" if a.get("match") == "dnslog"
                else f", asked {r} directly" if a.get("match") == "direct"
                else f", via {r} (matched by name, {a.get('gap', 0)} s after)" if a.get("match") == "name"
                else f", via {r} (likely: matched by address, {a.get('gap', 0)} s after)" if a.get("match") == "ip"
                else f" (via resolver {r}, PC unknown)")
    k = a.get("kind")
    n = f" ({a['count']}×)" if a.get("count", 1) > 1 else ""
    if k in ("security", "adult", "bypass", "blocked"):
        from .apps import label as app_label
        what = app_label(a.get("category") or "") or LABELS.get(
            a.get("category") or "", (a.get("category") or "Site").replace("_", " ").capitalize())
        verb = ("would have been blocked (audit mode)" if a.get("audit") else
                "visited (monitored)" if a.get("monitored") else "warned, and they continued" if a.get("continued") else "warned" if a.get("warned") else "blocked")
        return f"{what} {verb}: {who} → {a.get('site')}{n}"
    if k == "download":
        from .downloads import KINDS
        what = KINDS.get(a.get("category") or "", {}).get("name", "File")
        verb = ("would have been blocked (audit mode)" if a.get("audit") else "allowed (monitored)" if a.get("monitored")
                else "warned, and they continued" if a.get("continued") else "warned" if a.get("warned") else "blocked")
        files = ", ".join(a.get("files") or []) or "a file"
        return f"Download {verb} ({what}): {who} → {files} from {a.get('site')}{n}"
    if k == "virus":
        verb = "would have been blocked (audit mode)" if a.get("audit") else "blocked"
        files = ", ".join(a.get("files") or []) or "a file"
        viruses = ", ".join(a.get("viruses") or []) or "a virus"
        return f"Virus {verb} ({viruses}): {who} → {files} from {a.get('site')}{n}"
    if k == "search":
        words = "; ".join(f"\u201c{t}\u201d" for t in a.get("terms") or [])
        return f"Worrying search ({a.get('topic_label') or a.get('topic')}): {who} searched {words}{n}"
    if k == "remote":
        verb = ("blocked" if a.get("blocked") else "would have been blocked (audit mode)" if a.get("audit")
                else "in use")
        return f"Remote-control program {a.get('app_name')} {verb}: {who}{n}"
    if k == "dns_tunnel":
        return (f"Possible data hidden in DNS: {who} looked up {a.get('count')} long random names under "
                f"{a.get('site')} (like {a.get('example')})")
    if k == "beacon":
        return (f"Regular check-ins: {who} contacted {a.get('site')} every {_every(a.get('every') or 0)} for "
                f"{a.get('hours')} hours ({a.get('count')} times)")
    if k == "lookalike":
        return f"Look-alike site: {who} → {a.get('site')} ({a.get('why')})"
    if k == "big_upload":
        gb = (a.get("bytes") or 0) / 1e9
        return f"Big upload: {who} sent {gb:.1f} GB to {a.get('site')}" + (" mostly at night" if a.get("night") else "")
    if k in ("server_browse", "iot_browse"):
        what = "A server" if k == "server_browse" else "An IoT device"
        sites = ", ".join(a.get("sites") or [a.get("site") or ""])
        return f"{what} is browsing personal sites: {who} → {sites} ({a.get('count')} lookups)"
    if k == "first_vpn":
        return (f"First use of {a.get('app_name')} by this VPN user: {who}" if a.get("vpn_user")
                else f"First use of {a.get('app_name')} on this device: {who}")
    if k == "ids":
        esc = f" [IP-reputation rules silenced on this device; alerted anyway: {a['escalated']}]" if a.get("escalated") else ""
        return f"Intrusion alert: {a.get('signature')} ({who} ↔ {others_text(a)}){n}{esc}"
    if k == "request":
        return (f"Access request: {a.get('who') + ' at ' if a.get('who') else ''}{who} asks for {a.get('site')}"
                + (f": \u201c{a['why']}\u201d" if a.get("why") else "") + " (answer it on the Requests page)")
    if k == "new_device":
        extra = " · ".join(x for x in (a.get("maker"), a.get("what")) if x)
        return (f"New device: {who}" + (f" ({extra})" if extra else "")
                + (" - waiting to be let in (Devices page)" if a.get("waiting") else ""))
    if k == "service":
        return f"{a.get('service')} is not running ({a.get('state')})"
    if k == "cert_rejected":
        return (f"Inspection certificate rejected: {a.get('devices')} device(s), {a.get('sites')} site(s) in the last day"
                + (f", {a['suggest']} suggested for Don't inspect" if a.get("suggest") else "")
                + " (HTTPS inspection page)")
    if k == "ca_missing":
        return (f"Inspection CA missing on {a.get('count')} PC(s) in inspected groups ({', '.join(a.get('groups') or [])})"
                + (f", {a['incomplete']} with an incomplete chain" if a.get("incomplete") else "")
                + ": they will see certificate warnings (HTTPS inspection page)")
    if k == "ids_drops":
        return (f"Intrusion detection is not keeping up: it missed {a.get('pct')}% of the traffic in the last hour "
                "(the box is too busy; traffic itself is not slowed)")
    if k == "ids_flows_missed":
        return (f"Connection checks missed {a.get('pct')}% of connections in the last hour: an IP-reputation hit on a "
                "device with those rules silenced may have stayed silent (the box is too busy; detection carried on)")
    if k == "unfiltered":
        return "Traffic is passing unfiltered (fail-open)" + (f": {a['reason']}" if a.get("reason") else "")
    if k == "flapping":
        hold = a.get("hold") or 0
        return (f"The bypass relays are flapping: {a.get('count')} drops to bypass in the last hour, each a short link "
                f"drop for everyone ({a.get('reason') or 'no reason given'})"
                + (f"; now held in bypass for {hold // 60} min" if hold >= 60 else ""))
    if k == "audit":
        return "Audit mode: nothing is being blocked"
    if k == "memory":
        return (f"The box is low on memory: {a.get('available_mb')} MB free of {a.get('total_mb')} MB "
                "(the filter could be stopped; large category lists use the most)")
    if k == "files":
        return (f"The filter is running short of open files: {a.get('open')} of {a.get('limit')} in use "
                "(it restarts itself at 95%, a short pause in filtering)")
    if k == "hardware":
        return f"{a.get('title')}: {a.get('detail')}"
    if k == "lists_old":
        return "Category lists have not updated for days: " + ", ".join(a.get("categories") or [])
    return f"{k}: {a.get('site') or a.get('device') or ''}".strip()


def _message(new: list[dict], resolved: list[dict], skipped: int) -> tuple[str, str]:
    parts = []
    if new:
        parts.append(f"{len(new)} new alert{'s' if len(new) != 1 else ''}")
    if resolved:
        parts.append(f"{len(resolved)} resolved")
    from . import branding
    subject = branding.email_subject(", ".join(parts))
    lines = [f"{a['level'].upper()}: {describe(a)}" for a in new[:MAX_LINES]]
    if len(new) > MAX_LINES:
        lines.append(f"… and {len(new) - MAX_LINES} more")
    lines += [f"Resolved: {describe(a)}" for a in resolved]
    if skipped:
        lines.append(f"({skipped} earlier alert{'s' if skipped != 1 else ''} not sent: the hourly limit was reached. "
                     "See the wall screen or Activity.)")
    return subject, "\n".join(lines)


# ---- sending ----
def _ctx() -> ssl.SSLContext:
    return ssl.create_default_context(cafile=CA)


def send_email(e: dict, subject: str, body: str) -> None:
    m = EmailMessage()
    from . import branding
    name = branding.email_from_name()
    m["Subject"], m["To"] = subject, ", ".join(e["to"])
    m["From"] = formataddr((name, e["sender"])) if name else e["sender"]
    m["Date"], m["Message-ID"] = formatdate(localtime=True), make_msgid(domain=socket.gethostname())
    footer = branding.email_footer()
    m.set_content(body + ("\n\n-- \n" + footer + "\n" if footer.strip() else "\n"))
    port = int(e["port"])
    if e["security"] == "tls":
        s = smtplib.SMTP_SSL(e["host"], port, timeout=20, context=_ctx())
    else:
        s = smtplib.SMTP(e["host"], port, timeout=20)
    try:
        s.ehlo()
        if e["security"] == "starttls":
            s.starttls(context=_ctx())
            s.ehlo()
        if e["user"]:
            s.login(e["user"], e["password"])
        s.send_message(m)
    finally:
        try:
            s.quit()
        except (smtplib.SMTPException, OSError):
            pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A webhook answer that redirects is an error (never follow it, perhaps to plain http or this box)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirected ({code}); not followed", headers, fp)


def send_webhook(w: dict, subject: str, body: str, alerts: list[dict]) -> None:
    if w["format"] == "slack":
        # (device names, sites and requests come from the network: no <!channel> pings or disguised links)
        esc = lambda t: t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        payload = {"text": f"*{esc(subject)}*\n{esc(body)}"}
    elif w["format"] == "discord":
        payload = {"content": f"**{subject}**\n{body}"[:1990], "allowed_mentions": {"parse": []}}
    else:
        payload = {"box": socket.gethostname(), "subject": subject, "text": body,
                   "alerts": [{k: v for k, v in a.items() if k in ("id", "kind", "level", "device", "name", "user",
                                                                  "site", "category", "count", "first", "last",
                                                                  "signature", "service", "state", "resolved", "other", "others",
                                                                  "others_total", "others_nets", "others_new", "via", "via_name", "match",
                                                                  "dnslog", "dnslog_total", "relay")}
                              for a in alerts]}
    req = urllib.request.Request(w["url"], data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "web-filter-alerts"})
    op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_ctx()), _NoRedirect)
    with op.open(req, timeout=20) as r:
        r.read(1000)


def _send(d: dict, subject: str, body: str, alerts: list[dict]) -> list[str]:
    """Sends on every channel that is on; returns the errors (empty: all sent)."""
    errors = []
    if d["email"]["enabled"]:
        try:
            send_email(d["email"], subject, body)
        except (OSError, smtplib.SMTPException, ssl.SSLError) as e:
            errors.append(f"email: {e}")
    if d["webhook"]["enabled"]:
        try:
            send_webhook(d["webhook"], subject, body, alerts)
        except urllib.error.HTTPError as e:
            errors.append(f"webhook: the server answered {e.code}")
        except (OSError, ValueError) as e:
            errors.append(f"webhook: {getattr(e, 'reason', e)}")
    return errors


# ---- the loop ----
def _state() -> dict:
    try:
        with open(STATE) as f:
            s = json.load(f)
        if isinstance(s, dict) and isinstance(s.get("seen"), dict):
            return s
    except (OSError, ValueError):
        pass
    return {"seen": {}, "box": {}, "sent": [], "skipped": 0, "baseline": True}


def _save_state(s: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".alerts-")
    with os.fdopen(fd, "w") as f:
        json.dump(s, f)
    os.replace(tmp, STATE)


def check(now: int | None = None, feed: dict | None = None) -> dict:
    """One round: send what is new. Returns what happened (for tests and the page)."""
    from . import wall
    now = now or int(time.time())
    d = load()
    on = d["email"]["enabled"] or d["webhook"]["enabled"]
    with _LOCK:
        s = _state()
        if not on:
            if not s.get("baseline"):
                s = {"seen": {}, "box": {}, "sent": [], "skipped": 0, "baseline": True}
                _save_state(s)
            return {"sent": 0}
        feed = feed if feed is not None else wall.feed(now)
        limit = LEVELS.index(d["level"]) if d["level"] in LEVELS else 0
        current = [a for a in feed["alerts"] if a["level"] in LEVELS and LEVELS.index(a["level"]) <= limit]
        ids = {a["id"] for a in current}
        new = [a for a in current if a["id"] not in s["seen"]]
        box_now = {a["id"]: a for a in current if a.get("box")}
        resolved = [{**a, "resolved": True} for aid, a in s["box"].items() if aid not in box_now] if d["resolved"] else []
        # remember what is showing now; forget what has gone (it is sent again if it comes back)
        s["seen"] = {aid: s["seen"].get(aid, now) for aid in ids}
        s["box"] = {aid: {k: v for k, v in a.items() if k != "hosts"} for aid, a in box_now.items()}
        if s.pop("baseline", False):  # just turned on: what is already showing is not news
            _save_state(s)
            return {"sent": 0, "baseline": len(ids)}
        if not new and not resolved:
            _save_state(s)
            return {"sent": 0}
        s["sent"] = [t for t in s.get("sent", []) if t > now - 3600]
        if len(s["sent"]) >= MAX_PER_HOUR:
            s["skipped"] = s.get("skipped", 0) + len(new)
            _save_state(s)
            return {"sent": 0, "skipped": len(new)}
        try:   # the PC behind a DC's lookup, from the DNS log: waits a moment at most
            from . import elkdns
            if elkdns.on() and any(elkdns.wanted(a) for a in new):
                from .devices import Ident
                elkdns.enrich(new, Ident(), elkdns.WAIT)
        except Exception as x:   # noqa: BLE001 - the alert goes out as it is
            print(f"alerts: dns log: {x}", flush=True)
        subject, body = _message(new, resolved, s.get("skipped", 0))
        errors = _send(d, subject, body, new + resolved)
        _last.update({"time": now, "ok": not errors, "error": "; ".join(errors) or None,
                      "sent": len(new) + len(resolved)})
        if errors and len(errors) == int(d["email"]["enabled"]) + int(d["webhook"]["enabled"]):
            # nothing got through: try these again next round
            for a in new:
                s["seen"].pop(a["id"], None)
            for a in resolved:
                s["box"][a["id"]] = {k: v for k, v in a.items() if k != "resolved"}
        else:
            s["sent"].append(now)
            s["skipped"] = 0
        _save_state(s)
        return {"sent": len(new) + len(resolved), "subject": subject, "errors": errors}


def _loop() -> None:
    time.sleep(min(EVERY, 20))
    while True:
        try:
            check()
        except Exception as e:  # never let one bad round stop alerts for good
            _last.update({"time": int(time.time()), "ok": False, "error": f"internal: {e}"})
        time.sleep(EVERY)


def start() -> None:
    if EVERY > 0:
        threading.Thread(target=_loop, daemon=True, name="alerts").start()


# ---- API ----
class Email(BaseModel):
    enabled: bool = False
    host: str = Field(default="", max_length=253)
    port: int = Field(default=587, ge=1, le=65535)
    security: str = "starttls"
    user: str = Field(default="", max_length=200)
    password: str | None = Field(default=None, max_length=200)  # None: keep the saved one
    sender: str = Field(default="", max_length=254)
    to: list[str] = Field(default=[], max_length=20)


class Webhook(BaseModel):
    enabled: bool = False
    url: str = Field(default="", max_length=2000)
    format: str = "slack"


class Settings(BaseModel):
    level: str = "critical"
    resolved: bool = True
    email: Email = Email()
    webhook: Webhook = Webhook()


def _clean(body: Settings, old: dict) -> dict:
    if body.level not in LEVELS[:3]:
        raise HTTPException(422, "Choose critical, serious or warning.")
    e = body.email.model_dump()
    e["host"], e["user"], e["sender"] = e["host"].strip(), e["user"].strip(), e["sender"].strip()
    e["to"] = [x.strip() for x in e["to"] if x.strip()]
    if e["password"] is None:
        e["password"] = old["email"]["password"]
    if e["security"] not in SECURITY:
        raise HTTPException(422, "Unknown connection security.")
    if e["enabled"]:
        if not HOST.match(e["host"]):
            raise HTTPException(422, "Enter the mail server's name.")
        if not EMAIL.match(e["sender"]):
            raise HTTPException(422, "Enter the address the alerts come from.")
        if not e["to"] or not all(EMAIL.match(x) for x in e["to"]):
            raise HTTPException(422, "Enter at least one valid address to send the alerts to.")
        if e["security"] == "none" and e["user"]:
            raise HTTPException(422, "A password would be sent unencrypted: use STARTTLS or TLS, or a relay "
                                     "that needs no sign-in.")
        if e["user"] and not e["password"]:
            raise HTTPException(422, "Enter the password for the mail account.")
    w = body.webhook.model_dump()
    w["url"] = w["url"].strip()
    if w["format"] not in FORMATS:
        raise HTTPException(422, "Unknown webhook format.")
    if w["enabled"] and not re.match(r"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[^\s]*)?$", w["url"]):
        raise HTTPException(422, "The webhook address must start with https://")
    return {"level": body.level, "resolved": body.resolved, "email": e, "webhook": w}


@router.get("")
def get_alerts(request: Request, user: str = Depends(current_user)):
    out = _public(load())
    if session_role(request) != "admin":  # a Slack/Teams webhook address works as a password
        url = out.get("webhook", {}).get("url", "")
        if url:
            out["webhook"]["url"] = re.sub(r"^(https://[^/]+/).*$", r"\1…", url)
    return out


@router.put("")
def put_alerts(body: Settings, user: str = Depends(current_user)):
    with _LOCK:
        old = load()
        d = _clean(body, old)
        _save(d)
    _audit(user, "settings", email=d["email"]["enabled"], webhook=d["webhook"]["enabled"], level=d["level"])
    return _public(d)


class Test(BaseModel):
    channel: str


@router.post("/test")
def test(body: Test, user: str = Depends(current_user)):
    d = load()
    if body.channel not in ("email", "webhook"):
        raise HTTPException(422, "Unknown channel.")
    if not d[body.channel]["enabled"]:
        raise HTTPException(409, "Save it turned on first.")
    only = {**d, "email": {**d["email"], "enabled": body.channel == "email"},
            "webhook": {**d["webhook"], "enabled": body.channel == "webhook"}}
    from . import branding
    subject = branding.email_subject("Test")
    errors = _send(only, subject, "This is a test. Alerts from this box will arrive like this.",
                   [{"id": "test", "kind": "test", "level": "info"}])
    _audit(user, "test", channel=body.channel, ok=not errors)
    if errors:
        raise HTTPException(502, errors[0].split(": ", 1)[1])
    return {"sent": True}
