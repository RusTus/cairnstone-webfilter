"""Devices whose DNS goes through a server inside (usually a domain controller).

The box filters lookups as they cross it. A computer that asks the domain controller for names never sends a
lookup across the box: the DC asks the internet for it, so the box sees (and filters) the DC's lookup, under the
DC's policy group. Its connections still cross the box, and HTTPS ones are checked by site name under the
computer's own group. So such a device shows connections but no lookups of its own; the DC shows the lookups.

This finds both from the last hours of activity: the servers relaying lookups (the domain controllers that report
sign-ins, or any device with many lookups and few connections of its own) and the devices with connections but no
lookups.
"""
import time

from fastapi import APIRouter, Depends, Query

from .auth import current_user

router = APIRouter(prefix="/api/dnsvia")
MIN_CONNS = 10        # a device needs this many connections to count (one or two can be anything)
RELAY_LOOKUPS = 300   # a device with this many lookups and few connections of its own relays them


def relays_for_others(ip: str, lookups: int, connections: int) -> str | None:
    """Whether this device looks names up for other devices (it is their DNS server): "dc" for a domain controller
    that reports sign-ins, "relay" for any device with many lookups and few connections of its own, else None."""
    from . import users
    with users._LOCK:
        if ip in users._dc_addrs(users._load()):
            return "dc"
    return "relay" if lookups >= RELAY_LOOKUPS and connections * 20 < lookups else None


def collect(hours: int, now: int | None = None) -> dict:
    from . import activity, users
    from .devices import Ident
    now = now or int(time.time())
    since = now - hours * 3600
    looks: dict[str, int] = {}
    conns: dict[str, int] = {}
    last: dict[str, int] = {}
    for e in activity.STORE.snapshot():
        if e.t < since:
            continue
        if e.kind == "dns":
            looks[e.client] = looks.get(e.client, 0) + 1
        elif e.kind == "conn":
            conns[e.client] = conns.get(e.client, 0) + 1
            last[e.client] = max(last.get(e.client, 0), e.t)
    with users._LOCK:
        dcs = users._dc_addrs(users._load())
    ident = Ident()
    relays = []
    for ip, n in looks.items():
        dc = dcs.get(ip)
        if dc or (n >= RELAY_LOOKUPS and conns.get(ip, 0) * 20 < n):
            relays.append({"ip": ip, "name": ident.admin_name(ip) or ident.auto_name(ip) or dc, "dc": dc,
                           "lookups": n, "connections": conns.get(ip, 0)})
    relays.sort(key=lambda r: -r["lookups"])
    rset = {r["ip"] for r in relays}
    devices = [{"ip": ip, "name": ident.admin_name(ip) or ident.auto_name(ip), "user": ident.user(ip),
                "connections": n, "last": last.get(ip)}
               for ip, n in conns.items() if n >= MIN_CONNS and not looks.get(ip) and ip not in rset]
    devices.sort(key=lambda d: -d["connections"])
    direct = sum(1 for ip, n in looks.items() if ip not in rset)
    return {"hours": hours, "servers": relays[:20], "devices": devices[:300], "count": len(devices), "direct": direct}


@router.get("")
def get_dnsvia(hours: int = Query(24, ge=1, le=168), user: str = Depends(current_user)):
    return collect(hours)
