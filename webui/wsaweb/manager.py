"""Monthly summary for managers: one email a month, in plain words, about the month before - what the filter stopped,
the biggest risks, devices worth a look and how people's requests were answered. For managers and owners, not IT:
no category keys, no tables of numbers. Sent through the mail server set up for alerts.

Settings: CONF {"enabled", "day": 1-28 (day of the month), "hour": 0-23, "to": [addresses] (empty: the alert
recipients)}. When it was last sent: STATE_DIR/manager-sent.json.
"""
import datetime
import json
import os
import smtplib
import ssl
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, audit, current_user
from .summary import EMAIL, NAMES, _bytes, _num

CONF = os.environ.get("WSA_MANAGER_CONF", "/etc/wsa/manager-report.json")
SENT = os.path.join(STATE_DIR, "manager-sent.json")
EVERY = float(os.environ.get("WSA_SUMMARY_EVERY", "300"))
SECURITY = ("malware", "phishing", "cryptojacking", "threats", "newly_registered")
PLAIN = {"malware": "sites that spread malware", "phishing": "phishing sites (fake log-in pages)",
         "cryptojacking": "crypto-mining sites", "threats": "known dangerous sites", "newly_registered": "brand-new sites (often scams)"}

router = APIRouter(prefix="/api/manager-report")
_LOCK = threading.Lock()
_last: dict = {"time": 0, "ok": None, "error": None}


def load() -> dict:
    d = {"enabled": False, "day": 1, "hour": 8, "to": []}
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
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CONF), prefix=".manager-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, CONF)


def due(d: dict, now: float) -> float:
    """The latest time a report was due at or before now (local time)."""
    t = datetime.datetime.fromtimestamp(now)
    x = t.replace(day=int(d["day"]), hour=int(d["hour"]), minute=0, second=0, microsecond=0)
    if x > t:
        y, m = (x.year, x.month - 1) if x.month > 1 else (x.year - 1, 12)
        x = x.replace(year=y, month=m)
    return x.timestamp()


def month_of(at: float) -> tuple[int, int, str]:
    """The calendar month before the one `at` is in: (start, end, "November 2026")."""
    t = datetime.datetime.fromtimestamp(at)
    end = t.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    start = (end - datetime.timedelta(days=1)).replace(day=1)
    return int(start.timestamp()), int(end.timestamp()), start.strftime("%B %Y")


def _lower(name: str) -> str:
    """"Encrypted DNS" -> "encrypted DNS" (keeps abbreviations)."""
    return name if name[:2].isupper() else name[:1].lower() + name[1:]


def _pct(a, b) -> str:
    return f"{a * 100 / b:.1f}%" if b else "0%"


def _trend(now, before, word="") -> str:
    if not before:
        return ""
    p = round((now - before) * 100 / before)
    if abs(p) < 5:
        return ", about the same as the month before"
    return f", {abs(p)}% {'more' if p > 0 else 'fewer'}{word} than the month before"


def build(at: float) -> tuple[str, str]:
    from . import history, requests, status
    from .devices import Ident
    since, until, name = month_of(at)
    span = until - since
    with history._LOCK:
        db = history.connect()
        try:
            r = history.report(db, since, until, top=50)
            prev = history.report(db, since - span, since, top=1)["totals"]
            sec_q = ",".join("?" * len(SECURITY))
            sec = db.execute(f"SELECT category, SUM(blocks + warns) FROM hourly WHERE hour >= ? AND hour < ? AND category IN ({sec_q}) "
                             f"AND blocks + warns > 0 GROUP BY category ORDER BY 2 DESC", [since, until, *SECURITY]).fetchall()
            sec_dev = db.execute(f"SELECT client, SUM(blocks + warns) FROM hourly WHERE hour >= ? AND hour < ? AND category IN ({sec_q}) "
                                 f"AND blocks + warns > 0 GROUP BY client ORDER BY 2 DESC LIMIT 3", [since, until, *SECURITY]).fetchall()
            prev_sec = db.execute(f"SELECT COALESCE(SUM(blocks + warns), 0) FROM hourly WHERE hour >= ? AND hour < ? AND category IN ({sec_q})",
                                  [since - span, since, *SECURITY]).fetchone()[0]
            viruses = db.execute("SELECT COALESCE(SUM(blocks), 0) FROM hourly WHERE hour >= ? AND hour < ? AND category = 'virus'",
                                 [since, until]).fetchone()[0]
            downloads = db.execute("SELECT COALESCE(SUM(blocks), 0) FROM hourly WHERE hour >= ? AND hour < ? AND category LIKE 'dl:%'",
                                   [since, until]).fetchone()[0]
        finally:
            db.close()
    ident = Ident()
    t = r["totals"]
    n_sec = sum(x[1] for x in sec)

    def who(ip):
        n = ident.admin_name(ip) or ident.auto_name(ip)
        return f"{n} ({ip})" if n and n != ip else ip

    out = [f"The web filter in {name}", ""]
    if not t["lookups"]:
        out += ["No traffic was recorded last month. If that is unexpected, ask IT to check the filter.", ""]
    else:
        out += [f"In {name.split()[0]} the filter checked {_num(t['lookups'])} website visits from {_num(t['devices'])} devices"
                f"{_trend(t['lookups'], prev['lookups'])}. It stopped {_num(t['blocks'])} of them ({_pct(t['blocks'], t['lookups'])}).", ""]
        out += ["Keeping you safe"]
        if n_sec:
            kinds = ", ".join(f"{_num(c)} to {PLAIN.get(k, NAMES.get(k, k))}" for k, c in sec[:4])
            out += [f"  It stopped {_num(n_sec)} attempts to reach dangerous sites{_trend(n_sec, prev_sec)}: {kinds}.",
                    "  Most of these happen without anyone meaning to: an advert, a link in an email, or software calling home."]
            if sec_dev:
                out += ["  The devices that tried most often (worth a check for unwanted software):"]
                out += [f"    - {who(ip)}: {_num(n)} times" for ip, n in sec_dev]
        else:
            out += ["  No attempts to reach dangerous sites were seen."]
        if viruses:
            out += [f"  It caught {_num(viruses)} downloads with a virus in them."]
        if downloads:
            out += [f"  It stopped {_num(downloads)} downloads of programs or other risky files your rules do not allow."]
        out += [""]
        content = [c for c in r["categories"] if c["blocks"] and c["key"] not in SECURITY and c["key"] not in ("virus",)
                   and not c["key"].startswith("dl:")][:4]
        if content:
            out += ["Your rules at work",
                    "  The most blocked kinds of site: " + ", ".join(f"{_lower(NAMES.get(c['key'], c['key'].replace('_', ' ')))} ({_num(c['blocks'])})"
                                                                for c in content) + "."]
            out += [f"  Internet used through the filter: {_bytes(t['bytes'])} (secure sites).", ""]
    reqs = [x for x in requests.collect() if since <= int(x.get("t") or 0) < until]
    if reqs:
        ok = sum(x["status"] == "allowed" for x in reqs)
        no = sum(x["status"] == "declined" for x in reqs)
        wait = sum(x["status"] == "pending" for x in reqs)
        out += ["Requests from staff",
                f"  People asked {_num(len(reqs))} times for a blocked site to be opened: {ok} allowed, {no} declined"
                + (f", {wait} still waiting." if wait else "."), ""]
    down = [k for k, v in status.services().items() if v not in ("active", "unknown")]
    out += ["The filter itself", "  Working normally." if not down else
            "  Something needs IT's attention: " + ", ".join(down) + " is not running.", ""]
    out += ["IT can see the details on the filter's Reports page."]
    from . import branding
    return branding.email_subject(f"The web filter in {name}: {_num(n_sec)} dangerous sites stopped"), "\n".join(out)


def send(d: dict, at: float) -> None:
    from . import alerts
    mail = alerts.load()["email"]
    if not mail["host"] or not mail["sender"]:
        raise ValueError("Set up the mail server under Email first (Alerts page).")
    to = d["to"] or mail["to"]
    if not to:
        raise ValueError("No one to send it to.")
    subject, body = build(at)
    alerts.send_email({**mail, "to": to}, subject, body)


def check(now: float | None = None) -> bool:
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
    if last:  # (just turned on: start with the next one)
        try:
            send(d, when)
            _last.update({"time": int(now), "ok": True, "error": None})
            sent = True
        except (OSError, smtplib.SMTPException, ssl.SSLError, ValueError) as e:
            _last.update({"time": int(now), "ok": False, "error": str(e)})
            if now - when < 3600:
                return False
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".manager-")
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
        except Exception as e:  # noqa: BLE001
            _last.update({"time": int(time.time()), "ok": False, "error": f"internal: {e}"})
        time.sleep(EVERY)


def start() -> None:
    if EVERY > 0:
        threading.Thread(target=_loop, daemon=True, name="manager-report").start()


def _next(d: dict, now: float) -> int:
    if not d["enabled"]:
        return 0
    t = datetime.datetime.fromtimestamp(due(d, now))
    y, m = (t.year, t.month + 1) if t.month < 12 else (t.year + 1, 1)
    return int(t.replace(year=y, month=m).timestamp())


class Settings(BaseModel):
    enabled: bool = False
    day: int = Field(default=1, ge=1, le=28)
    hour: int = Field(default=8, ge=0, le=23)
    to: list[str] = Field(default=[], max_length=20)


@router.get("")
def get_settings(user: str = Depends(current_user)):
    from . import alerts
    d = load()
    mail = alerts.load()["email"]
    return {**d, "mail_ready": bool(mail["host"] and mail["sender"]), "alert_recipients": mail["to"],
            "next": _next(d, time.time()), "last": dict(_last)}


@router.put("")
def put_settings(body: Settings, user: str = Depends(current_user)):
    to = [x.strip() for x in body.to if x.strip()]
    if not all(EMAIL.match(x) for x in to):
        raise HTTPException(422, "Check the addresses to send it to.")
    d = {"enabled": body.enabled, "day": body.day, "hour": body.hour, "to": to}
    with _LOCK:
        _save(d)
        try:
            os.unlink(SENT)
        except OSError:
            pass
        if d["enabled"]:
            check()
    audit(user, "manager report", enabled=d["enabled"], day=d["day"])
    return get_settings(user)


@router.get("/preview")
def preview(this_month: bool = False, user: str = Depends(current_user)):
    """Last month's report, or this month's so far."""
    at = time.time()
    if this_month:
        t = datetime.datetime.fromtimestamp(at)
        at = (t.replace(day=28) + datetime.timedelta(days=4)).replace(day=1, hour=12).timestamp()
    subject, body = build(at)
    return {"subject": subject, "text": body}


@router.post("/send")
def send_now(user: str = Depends(current_user)):
    """Sends last month's report now, to check it arrives."""
    try:
        send(load(), time.time())
    except ValueError as e:
        raise HTTPException(409, str(e))
    except (OSError, smtplib.SMTPException, ssl.SSLError) as e:
        raise HTTPException(502, f"Could not send: {e}")
    audit(user, "manager report", what="sent now")
    return {"sent": True}
