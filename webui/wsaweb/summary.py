"""Summary report by email: a daily or weekly digest of what the filter did, sent through the mail server set up for
alerts. Settings: CONF ({"enabled", "every": "daily"|"weekly", "weekday": 0-6 (Monday = 0), "hour": 0-23,
"to": [addresses] (empty: the alert recipients)}). When it was last sent: STATE_DIR/summary-sent.json.
"""
import datetime
import json
import os
import re
import smtplib
import socket
import ssl
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import ADMIN_LOG, STATE_DIR, audit, current_user

CONF = os.environ.get("WSA_SUMMARY_CONF", "/etc/wsa/summary.json")
SENT = os.path.join(STATE_DIR, "summary-sent.json")
EVERY = float(os.environ.get("WSA_SUMMARY_EVERY", "300"))
EMAIL = re.compile(r"^[^@\s,;<>]{1,64}@[A-Za-z0-9.-]{1,253}$")
NAMES = {"malware": "Malware", "phishing": "Phishing", "cryptojacking": "Crypto mining", "gambling": "Gambling",
         "games": "Games", "dating": "Dating", "social_networks": "Social networks", "warez": "Piracy",
         "filehosting": "File hosting", "vpn": "VPN", "doh": "Encrypted DNS", "adult": "Adult", "threats": "Security threat", "newly_registered": "Newly registered",
         "quic": "QUIC (HTTP/3)", "deny-list": "Blocked by admin", "allow-only": "Not on the allow list", "captive": "Sign-in check", "dl:programs": "Program download",
         "dl:scripts": "Script download", "dl:disk_images": "Disk image download", "dl:encrypted": "Password-protected archive",
         "virus": "Virus"}
DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")

router = APIRouter(prefix="/api/summary")
_LOCK = threading.Lock()
_last: dict = {"time": 0, "ok": None, "error": None}


def load() -> dict:
    d = {"enabled": False, "every": "weekly", "weekday": 0, "hour": 7, "to": []}
    try:
        with open(CONF) as f:
            got = json.load(f)
        if isinstance(got, dict):
            d.update({k: got[k] for k in d if k in got})
    except (OSError, ValueError):
        pass
    return d


def _save(d: dict) -> None:
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CONF), prefix=".summary-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, CONF)


def due(d: dict, now: float) -> float:
    """The latest time a report was due at or before now (local time)."""
    t = datetime.datetime.fromtimestamp(now).replace(hour=int(d["hour"]), minute=0, second=0, microsecond=0)
    if d["every"] == "weekly":
        t -= datetime.timedelta(days=(t.weekday() - int(d["weekday"])) % 7)
    if t.timestamp() > now:
        t -= datetime.timedelta(days=7 if d["every"] == "weekly" else 1)
    return t.timestamp()


def _num(n) -> str:
    return f"{int(n or 0):,}"


def _bytes(n) -> str:
    n = float(n or 0)
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024


def _change(now, before) -> str:
    if not before:
        return ""
    p = round((now - before) * 100 / before)
    return f" ({'+' if p >= 0 else ''}{p}% on the period before)"


def _sign_in_failures(since: int, until: int) -> int:
    n = 0
    try:
        with open(ADMIN_LOG, "rb") as f:
            f.seek(max(0, os.path.getsize(ADMIN_LOG) - (8 << 20)))
            for ln in f:
                if b'"sign-in"' in ln and b'"ok": false' in ln:
                    try:
                        if since <= json.loads(ln)["t"] < until:
                            n += 1
                    except (ValueError, KeyError):
                        pass
    except OSError:
        pass
    return n


# Admin log lines that change nothing (sign-ins, downloads, views): left out of What changed.
QUIET = {"sign-in", "sign-out", "device-sign-in", "device-sign-out", "download", "test", "run", "report", "terminal-open",
         "terminal-close", "terminal-refused", "extension-policy-download", "alert-handled", "wall-keep", "phone-act"}


def _changes(since: int, until: int) -> list[str]:
    """Settings changed by administrators in the period, one line per person and area (Admin log page)."""
    from . import adminlog
    seen: dict[tuple[str, str], dict] = {}
    for r in adminlog._tail():
        if not since <= r["t"] <= until or r.get("action") in QUIET:
            continue
        act = str(r.get("action") or "")
        if not act:
            continue
        k = (str(r.get("user") or "?"), act)
        x = seen.setdefault(k, {"n": 0, "groups": set()})
        x["n"] += 1
        for c in r.get("changes") or []:
            if isinstance(c, dict) and c.get("group"):
                x["groups"].add(str(c["group"]))
    out = []
    for (user, act), x in sorted(seen.items(), key=lambda kv: -kv[1]["n"]):
        what = "Policy" if act == "policy" else act.replace("-", " ").capitalize()
        if x["groups"]:
            what += " (" + ", ".join(sorted(x["groups"])[:4]) + (", ..." if len(x["groups"]) > 4 else "") + ")"
        out.append(f"  {user}: {what}" + (f", {x['n']} times" if x["n"] > 1 else ""))
    return out


def _new_apps(db, since: int, until: int) -> list[str]:
    """Apps first seen in the period (only once the history reaches back before it, so a new box lists none)."""
    from . import apps
    try:
        oldest = db.execute("SELECT MIN(hour) FROM apps_seen").fetchone()[0]
        if oldest is None or oldest >= since:
            return []
        rows = db.execute("SELECT app, MIN(hour) AS first, COUNT(DISTINCT client) FROM apps_seen GROUP BY app "
                          "HAVING first >= ? AND first < ? ORDER BY 3 DESC", (since, until)).fetchall()
        names = {a["id"]: a["name"] for a in apps.load()["apps"]}
    except Exception:  # noqa: BLE001 (the report goes out without it)
        return []
    return [f"  {names.get(a, a)}: {n} device{'s' if n != 1 else ''}" for a, _, n in rows]


def _new_devices(ident, since: int, until: int) -> list[str]:
    from . import language
    new = []
    for mac, rec in (getattr(ident, "sense", None) or {}).items():
        first = int(rec.get("first") or 0)
        if since <= first < until:
            ips = sorted((rec.get("ips") or {}).items(), key=lambda x: -x[1])
            ip = ips[0][0] if ips else "-"
            what = " · ".join(x for x in (rec.get("maker"), rec.get("kind"), rec.get("os")) if x) or "unknown maker"
            new.append((first, f"  {ip:<15}  {what}, first seen {language.day(first)}"))
    return [x for _, x in sorted(new)]


def what_changed(db, ident, since: int, until: int) -> list[str]:
    """The What changed part of the report: new devices, apps seen for the first time, settings changed."""
    out = []
    devs = _new_devices(ident, since, until)
    if devs:
        out += [f"New devices ({len(devs)}):"] + devs[:10] + (["  ... (Devices page)"] if len(devs) > 10 else []) + [""]
    apps = _new_apps(db, since, until)
    if apps:
        out += [f"Apps seen for the first time ({len(apps)}):"] + apps[:10] + [""]
    ch = _changes(since, until)
    if ch:
        out += ["Settings changed (Admin log page):"] + ch[:12] + [""]
    return (["What changed", "------------"] + out) if out else ["What changed: no new devices or apps, no settings changed.", ""]


def build(d: dict, until: float) -> tuple[str, str]:
    """The subject and text of the report for the period that ends at `until`."""
    from . import history, requests, status
    span = 7 * 86400 if d["every"] == "weekly" else 86400
    until = int(until)
    since = until - span
    with history._LOCK:
        db = history.connect()
        try:
            r = history.report(db, since, until, top=10)
            prev = history.report(db, since - span, since, top=1)["totals"]
            from .devices import Ident
            ident = Ident()
            changed = what_changed(db, ident, since, until)
        finally:
            db.close()
    t = r["totals"]
    host = socket.gethostname()
    label = "Weekly" if d["every"] == "weekly" else "Daily"
    from . import language  # Settings, Language: day and month order, 12- or 24-hour clock
    period = language.day(since) + " to " + language.day(until, year=True) + ", " + language.clock(until)
    lines = [f"{label} summary for the web filter on {host}", period, ""]
    lines += [f"Lookups:          {_num(t['lookups'])}{_change(t['lookups'], prev['lookups'])}",
              f"Blocked:          {_num(t['blocks'])}{_change(t['blocks'], prev['blocks'])}",
              f"Warned, went on:  {_num(t['continues'])}",
              f"Data (HTTPS):     {_bytes(t['bytes'])}",
              f"Devices:          {_num(t['devices'])}", ""]
    cats = [c for c in r["categories"] if c["blocks"]][:6]
    if cats:
        lines += ["Blocked, by category:"] + [f"  {_num(c['blocks']):>9}  {NAMES.get(c['key'], c['key'].replace('_', ' '))}" for c in cats] + [""]
    sites = [s for s in r["blocked_sites"] if s["blocks"]][:10]
    if sites:
        lines += ["Most blocked sites:"] + [f"  {_num(s['blocks']):>9}  {s['key']}" for s in sites] + [""]
    devs = sorted((x for x in r["devices"] if x["blocks"]), key=lambda x: -x["blocks"])[:5]
    if devs:
        lines += ["Devices with the most blocks:"]
        for x in devs:
            name = ident.admin_name(x["key"]) or ident.auto_name(x["key"])
            lines.append(f"  {_num(x['blocks']):>9}  {x['key']}" + (f" ({name})" if name and name != x["key"] else ""))
        lines.append("")
    if not t["lookups"]:
        lines += ["No traffic was recorded in this period. If that is unexpected, check the bridge on the Status page.", ""]
    lines += changed
    notes = []
    pending = sum(x["status"] == "pending" for x in requests.collect())
    if pending:
        notes.append(f"{pending} access request(s) waiting for an answer (Requests page).")
    fails = _sign_in_failures(since, until)
    if fails:
        notes.append(f"{fails} failed sign-in(s) to the web interface (Admin log page).")
    from . import users
    notes += users.dc_problems()
    down = [k for k, v in status.services().items() if v not in ("active", "unknown")]
    if down:
        notes.append("Not running now: " + ", ".join(down) + " (Status page).")
    lines += (["Worth a look:"] + [f"  - {n}" for n in notes]) if notes else ["Nothing else needs attention."]
    from . import branding
    return branding.email_subject(f"{label} summary: {_num(t['blocks'])} blocked"), "\n".join(lines)


def _recipients(d: dict, mail: dict) -> list[str]:
    return d["to"] or mail["to"]


def send(d: dict, until: float) -> None:
    from . import alerts
    mail = alerts.load()["email"]
    if not mail["host"] or not mail["sender"]:
        raise ValueError("Set up the mail server under Email first (Alerts page).")
    to = _recipients(d, mail)
    if not to:
        raise ValueError("No one to send it to.")
    subject, body = build(d, until)
    alerts.send_email({**mail, "to": to}, subject, body)


def check(now: float | None = None) -> bool:
    """Sends the report if one is due and not sent yet. Returns True if it sent one."""
    now = now or time.time()
    d = load()
    if not d["enabled"]:
        return False
    when = due(d, now)
    try:
        with open(SENT) as f:
            last = float(json.load(f).get("due", 0))
    except (OSError, ValueError, AttributeError):
        last = 0
    if last >= when:
        return False
    sent = False
    if last:  # (just turned on: start with the next one, don't send a report for the past at once)
        try:
            send(d, when)
            _last.update({"time": int(now), "ok": True, "error": None})
            sent = True
        except (OSError, smtplib.SMTPException, ssl.SSLError, ValueError) as e:
            _last.update({"time": int(now), "ok": False, "error": str(e)})
            if now - when < 3600:
                return False  # try again on the next round, for up to an hour
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".summary-")
    with os.fdopen(fd, "w") as f:
        json.dump({"due": when}, f)
    os.replace(tmp, SENT)
    return sent


def _loop() -> None:
    time.sleep(min(EVERY, 30))
    while True:
        try:
            with _LOCK:
                check()
        except Exception as e:  # never let one bad round stop the reports for good
            _last.update({"time": int(time.time()), "ok": False, "error": f"internal: {e}"})
        time.sleep(EVERY)


def start() -> None:
    if EVERY > 0:
        threading.Thread(target=_loop, daemon=True, name="summary").start()


def _next(d: dict, now: float) -> int:
    step = 7 * 86400 if d["every"] == "weekly" else 86400
    return int(due(d, now) + step) if d["enabled"] else 0


# ---- API ----
class Settings(BaseModel):
    enabled: bool = False
    every: str = "weekly"
    weekday: int = Field(default=0, ge=0, le=6)
    hour: int = Field(default=7, ge=0, le=23)
    to: list[str] = Field(default=[], max_length=20)


@router.get("")
def get_summary(user: str = Depends(current_user)):
    from . import alerts
    d = load()
    mail = alerts.load()["email"]
    return {**d, "mail_ready": bool(mail["host"] and mail["sender"]), "alert_recipients": mail["to"],
            "next": _next(d, time.time()), "last": dict(_last)}


@router.put("")
def put_summary(body: Settings, user: str = Depends(current_user)):
    if body.every not in ("daily", "weekly"):
        raise HTTPException(422, "Daily or weekly.")
    to = [x.strip() for x in body.to if x.strip()]
    if not all(EMAIL.match(x) for x in to):
        raise HTTPException(422, "Check the addresses to send it to.")
    d = {"enabled": body.enabled, "every": body.every, "weekday": body.weekday, "hour": body.hour, "to": to}
    with _LOCK:
        _save(d)
        try:
            os.unlink(SENT)  # (re)start from the next one
        except OSError:
            pass
        if d["enabled"]:
            check()
    audit(user, "summary report", enabled=d["enabled"], every=d["every"])
    return get_summary(user)


@router.get("/preview")
def preview(user: str = Depends(current_user)):
    d = load()
    subject, body = build(d, time.time())
    return {"subject": subject, "text": body}


@router.post("/send")
def send_now(user: str = Depends(current_user)):
    """Sends the report for the period up to now, to check it arrives."""
    try:
        send(load(), time.time())
    except ValueError as e:
        raise HTTPException(409, str(e))
    except (OSError, smtplib.SMTPException, ssl.SSLError) as e:
        raise HTTPException(502, f"Could not send: {e}")
    audit(user, "summary report", what="sent now")
    return {"sent": True}
