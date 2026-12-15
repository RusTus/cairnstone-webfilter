"""Trusted vulnerability scanners: a device (by its network card, else a fixed address) whose scans of the inside
networks raise no intrusion alerts on the wall, by email, webhook or phone. They are still listed on the Intrusions
page, marked "Trusted scanner".

Only alerts on connections the scanner opened to an address inside the home networks (the replies included) are
quieted. Anything it sends to the internet still raises (a scanner that is taken over is not hidden), and traffic
other devices start to it, web filtering and every other check stay as they are. An optional weekly time window
(any days and hours, local time) limits it to the scan times; with none it is on all the time.

Kept in STATE_DIR/ids-scanners.json; each change goes to the Admin log with its reason.
"""
import ipaddress
import json
import os
import re
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit, current_user

FILE = os.path.join(STATE_DIR, "ids-scanners.json")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
WEEK = 7 * 1440
router = APIRouter(prefix="/api/ids/scanners")
_LOCK = threading.Lock()


def load() -> list[dict]:
    try:
        with open(FILE) as f:
            d = json.load(f)
        lst = d.get("scanners") if isinstance(d, dict) else None
        return [x for x in lst if isinstance(x, dict) and (x.get("mac") or x.get("ip"))] if isinstance(lst, list) else []
    except (OSError, ValueError):
        return []


def _save(lst: list[dict]) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".ids-scanners-")
    with os.fdopen(fd, "w") as f:
        json.dump({"scanners": lst}, f, indent=1)
    os.replace(tmp, FILE)


def _minute(day: int, hhmm: str) -> int:
    h, m = hhmm.split(":")
    return day * 1440 + int(h) * 60 + int(m)


def in_window(entry: dict, t: float) -> bool:
    """Whether the scanner setting counts at time t (local): always with no window, else inside any weekly span
    (a span may run over midnight and over the end of the week: Sat 20:00 to Mon 05:00)."""
    spans = entry.get("windows") or []
    if not spans:
        return True
    lt = time.localtime(t)
    m = lt.tm_wday * 1440 + lt.tm_hour * 60 + lt.tm_min
    for w in spans:
        s, e = _minute(w["from_day"], w["from_time"]), _minute(w["to_day"], w["to_time"])
        if (s <= m < e) if s < e else (m >= s or m < e):
            return True
    return False


def addresses(ident=None) -> dict[str, dict]:
    """Address -> the scanner entry it is now: by network card (every address that card has now), else fixed."""
    lst = load()
    if not lst:
        return {}
    out: dict[str, dict] = {}
    if any(x.get("mac") for x in lst):
        if ident is None:
            from .devices import Ident
            ident = Ident()
        by_mac: dict[str, list[str]] = {}
        for ip, mac in ident.mac_of.items():
            by_mac.setdefault(mac, []).append(ip)
        for x in lst:
            for ip in by_mac.get(x.get("mac") or "", []):
                out[ip] = x
    for x in lst:
        if not x.get("mac") and x.get("ip"):
            out.setdefault(x["ip"], x)
    return out


def _inside(ip, nets) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return any(a.version == n.version and a in n for n in nets)


def originator(a: dict) -> tuple:
    """(the side that opened the connection, the other side) of an intrusion alert: Suricata's flow addresses when it
    gives them, else the packet's (a reply, "to_client", came from the side that did not open it)."""
    o, r = a.get("flow_src"), a.get("flow_dst")
    if o and r:
        return o, r
    if a.get("direction") == "to_client":
        return a.get("dst"), a.get("src")
    return a.get("src"), a.get("dst")


def quiet(a: dict, nets, scan: dict[str, dict]) -> dict | None:
    """The scanner entry when this alert is a trusted scanner's scan of the inside networks (in its window); else
    None. Never when the other side is outside: what a scanner sends to the internet still raises."""
    if not scan:
        return None
    o, other = originator(a)
    x = scan.get(o)
    if x and _inside(other, nets) and in_window(x, a["t"]):
        return x
    return None


def label(x: dict) -> str:
    return x.get("name") or x.get("ip") or x.get("mac") or ""


def window_text(x: dict) -> str:
    spans = x.get("windows") or []
    if not spans:
        return "always"
    return ", ".join(f"{DAYS[w['from_day']]} {w['from_time']}–{DAYS[w['to_day']]} {w['to_time']}" for w in spans)


def for_ip(ip: str, ident=None) -> dict | None:
    """This address's scanner setting (for the device page), with whether it counts now."""
    x = addresses(ident).get(ip)
    if not x:
        return None
    return {**x, "active": in_window(x, time.time()), "window_text": window_text(x)}


# ---- settings (device page) ----
class Window(BaseModel):
    from_day: int = Field(ge=0, le=6)   # 0 Monday ... 6 Sunday
    from_time: str = Field(max_length=5)
    to_day: int = Field(ge=0, le=6)
    to_time: str = Field(max_length=5)


class Set(BaseModel):
    ip: str = Field(max_length=64)
    on: bool
    windows: list[Window] = Field(default_factory=list, max_length=14)
    reason: str = Field(min_length=10, max_length=300)


@router.get("")
def get_scanners(user: str = Depends(current_user)):
    out = []
    for x in load():
        out.append({**x, "active": in_window(x, time.time()), "window_text": window_text(x)})
    return {"scanners": out}


@router.put("")
def put_scanner(body: Set, user: str = Depends(admin_user)):
    try:
        ip = str(ipaddress.ip_address(body.ip.strip()))
    except ValueError:
        raise HTTPException(422, "Not an address.")
    reason = " ".join(body.reason.split())
    if len(reason) < 10:
        raise HTTPException(422, "Say why (at least 10 characters): it goes to the Admin log.")
    wins = []
    for w in body.windows:
        if not TIME_RE.match(w.from_time) or not TIME_RE.match(w.to_time):
            raise HTTPException(422, "Times are HH:MM (24-hour), for example 20:00.")
        if (w.from_day, w.from_time) == (w.to_day, w.to_time):
            raise HTTPException(422, "A time window must start and end at different times (leave it out for always).")
        wins.append(w.model_dump())
    from .devices import Ident
    ident = Ident()
    mac = ident.mac_of.get(ip)
    mac = mac if mac and MAC_RE.match(mac) else None
    name = ident.admin_name(ip) or ident.auto_name(ip) or ""
    with _LOCK:
        lst = load()
        mine = addresses(ident).get(ip)
        lst = [x for x in lst if x is not mine and x != mine]
        if body.on:
            lst.append({"mac": mac, "ip": None if mac else ip, "name": name, "windows": wins, "by": user,
                        "t": int(time.time()), "reason": reason})
        _save(lst)
    audit(user, "trusted scanner", device=ip, name=name, mac=mac, on=body.on,
          window=window_text({"windows": wins}) if body.on else None, reason=reason)
    return {"scanner": for_ip(ip, ident)}


def summary(scan: dict[str, dict], quieted) -> list[dict]:
    """The scanners that are set, for the Intrusions page: name, addresses now, window, on now, alerts quieted
    (quieted: id(entry) -> count)."""
    out, seen = [], {}
    for ip, x in scan.items():
        if id(x) in seen:
            seen[id(x)]["ips"].append(ip)
            continue
        seen[id(x)] = r = {"name": label(x), "ips": [ip], "mac": x.get("mac"), "window_text": window_text(x),
                           "always": not x.get("windows"), "active": in_window(x, time.time()),
                           "quieted": quieted.get(id(x), 0)}
        out.append(r)
    return out
