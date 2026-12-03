"""Devices: names the admin gives to addresses, the list of devices seen, and one device's activity.

The timeline groups a device's lookups and connections into visits: everything for one site (its main
domain, so en.wikipedia.org and upload.wikimedia.org stay separate but www. and cdn. parts of one site
join) with no gap longer than VISIT_GAP.
"""
import ipaddress
import json
import os
import tempfile
import threading
import time
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .activity import STORE, Event
from .auth import STATE_DIR, current_user

NAMES_FILE = os.path.join(STATE_DIR, "devices.json")
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
VISIT_GAP = 10 * 60
router = APIRouter(prefix="/api/devices")
_LOCK = threading.Lock()
# second-level labels under a country code that are not a site by themselves (example.co.uk)
_SLD = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil", "nic", "sch"}


def site_of(host: str) -> str:
    """The main domain of a host name: www.bbc.co.uk -> bbc.co.uk, a.b.example.com -> example.com."""
    parts = host.lower().rstrip(".").split(".")
    if len(parts) <= 2 or all(p.isdigit() for p in parts):
        return host.lower()
    n = 3 if len(parts[-1]) == 2 and parts[-2] in _SLD else 2
    return ".".join(parts[-n:])


# ---- names ----
def load_names() -> dict[str, str]:
    try:
        with open(NAMES_FILE) as f:
            d = json.load(f)
        return {k: v["name"] for k, v in d.items() if isinstance(v, dict) and v.get("name")}
    except (OSError, ValueError):
        return {}


def _save_names(names: dict[str, str]) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".devices-")
    with os.fdopen(fd, "w") as f:
        json.dump({k: {"name": v} for k, v in sorted(names.items())}, f, indent=1)
    os.replace(tmp, NAMES_FILE)


def _ip(addr: str) -> str:
    try:
        return str(ipaddress.ip_address(addr.strip()))
    except ValueError:
        raise HTTPException(422, f'"{addr}" is not a device address.')


class Name(BaseModel):
    name: str = Field(max_length=64)


@router.get("/names")
def get_names(user: str = Depends(current_user)):
    return load_names()


@router.put("/{addr}")
def set_name(addr: str, body: Name, user: str = Depends(current_user)):
    ip = _ip(addr)
    name = " ".join(body.name.split())
    if any(ord(c) < 32 for c in name):
        raise HTTPException(422, "The name has characters that are not allowed.")
    with _LOCK:
        names = load_names()
        old = names.get(ip)
        if name:
            names[ip] = name
        else:
            names.pop(ip, None)
        _save_names(names)
    if old != (name or None):
        try:
            with open(ADMIN_LOG, "a") as f:
                f.write(json.dumps({"t": int(time.time()), "user": user, "what": "device-name", "device": ip,
                                    "from": old, "to": name or None}) + "\n")
        except OSError:
            pass
    return {"ip": ip, "name": name or None}


# ---- devices seen ----
def device_list(events: list[Event], since: int, names: dict[str, str]) -> list[dict]:
    devs: dict[str, dict] = {}
    for e in events:
        if e.t < since:
            continue
        d = devs.get(e.client)
        if d is None:
            d = devs[e.client] = {"ip": e.client, "first": e.t, "last": e.t, "lookups": 0, "blocks": 0,
                                  "bytes": 0, "group": None, "sites": set()}
        d["last"] = max(d["last"], e.t)
        if e.group:
            d["group"] = e.group
        if e.kind == "dns":
            d["lookups"] += 1
            d["sites"].add(site_of(e.site))
        if e.action == "block":
            d["blocks"] += 1
        if e.kind == "end":
            d["bytes"] += e.bytes_up + e.bytes_down
    out = []
    for d in devs.values():
        d["sites"] = len(d["sites"])
        d["name"] = names.get(d["ip"])
        out.append(d)
    for ip, name in names.items():
        if ip not in devs:
            out.append({"ip": ip, "name": name, "first": None, "last": None, "lookups": 0, "blocks": 0,
                        "bytes": 0, "group": None, "sites": 0})
    out.sort(key=lambda d: -(d["last"] or 0))
    return out


@router.get("")
def get_devices(hours: int = Query(24 * 7, ge=1, le=24 * 31), user: str = Depends(current_user)):
    return device_list(STORE.snapshot(), int(time.time()) - hours * 3600, load_names())


# ---- one device ----
def timeline(events: list[Event], limit: int = 400) -> list[dict]:
    """Visits, newest first. A connection's usage line arrives when it ends, so its span (start = end - secs)
    can reach back over earlier activity: spans are merged per site after sorting by start."""
    by_site: dict[str, list[tuple[int, Event]]] = {}
    for e in events:
        start = e.t - e.secs if e.kind == "end" else e.t
        by_site.setdefault(site_of(e.site), []).append((start, e))
    visits: list[dict] = []
    for key, items in by_site.items():
        items.sort(key=lambda x: x[0])
        v = None
        for start, e in items:
            if v is None or start - v["end"] > VISIT_GAP:
                v = {"site": key, "start": start, "end": e.t, "hosts": Counter(), "lookups": 0, "connections": 0,
                     "bytes": 0, "blocked": 0, "category": None, "actions": set()}
                visits.append(v)
            v["end"] = max(v["end"], e.t)
            v["hosts"][e.site] += 1
            v["actions"].add(e.action)
            if e.kind == "dns":
                v["lookups"] += 1
            elif e.kind == "conn":
                v["connections"] += 1
            else:
                v["bytes"] += e.bytes_up + e.bytes_down
            if e.action == "block":
                v["blocked"] += 1
                v["category"] = e.category or v["category"]
    visits.sort(key=lambda v: v["start"], reverse=True)
    out = []
    for v in visits[:limit]:
        v["hosts"] = [h for h, _ in v["hosts"].most_common(4)]
        v["actions"] = sorted(v["actions"])
        out.append(v)
    return out


def device_detail(events: list[Event], ip: str, since: int, hours: int, names: dict[str, str]) -> dict:
    mine = [e for e in events if e.client == ip and e.t >= since]
    span = 3600 if hours <= 48 else 6 * 3600 if hours <= 24 * 8 else 24 * 3600
    now = int(time.time())
    first_bucket = (since // span) * span
    n = (now - first_bucket) // span + 1
    buckets = [{"t": first_bucket + i * span, "lookups": 0, "blocks": 0} for i in range(n)]
    lookups = blocks = up = down = 0
    sites: set[str] = set()
    data_site: Counter = Counter()
    blocked_site: Counter = Counter()
    blocked_cat: Counter = Counter()
    group = None
    for e in mine:
        group = e.group or group
        b = buckets[min(n - 1, max(0, (e.t - first_bucket) // span))]
        if e.kind == "dns":
            lookups += 1
            b["lookups"] += 1
            sites.add(site_of(e.site))
        if e.action == "block":
            blocks += 1
            b["blocks"] += 1
            blocked_site[e.site] += 1
            blocked_cat[e.category or "other"] += 1
        if e.kind == "end":
            up += e.bytes_up
            down += e.bytes_down
            data_site[site_of(e.site)] += e.bytes_up + e.bytes_down
    return {
        "ip": ip, "name": names.get(ip), "group": group, "since": since, "bucket_secs": span,
        "first": mine[0].t if mine else None, "last": mine[-1].t if mine else None,
        "lookups": lookups, "blocks": blocks, "bytes_up": up, "bytes_down": down, "sites": len(sites),
        "hours": buckets, "data_sites": data_site.most_common(8), "blocked_sites": blocked_site.most_common(8),
        "blocked_categories": blocked_cat.most_common(8), "timeline": timeline(mine),
    }


@router.get("/{addr}")
def get_device(addr: str, hours: int = Query(24, ge=1, le=24 * 31), user: str = Depends(current_user)):
    ip = _ip(addr)
    return device_detail(STORE.snapshot(), ip, int(time.time()) - hours * 3600, hours, load_names())
