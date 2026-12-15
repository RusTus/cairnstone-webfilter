"""Devices and programs that reject the HTTPS inspection certificate (inspected groups).

The filter writes an "untrusted" line only when a device got our certificate and then turned it down: "certain" when
it sent a TLS alert about the certificate (unknown_ca, bad_certificate, certificate_unknown, access_denied,
decrypt_error), "likely" when it hung up or reset before finishing the handshake. Nothing else is counted: a site
that cannot be reached (our certificate is never shown), a device that drops before our certificate or closes after
a finished handshake, sites that are not inspected, QUIC blocked on purpose (inspect.rs `rejection`).

A "likely" one counts only when it happens LIKELY_MIN times for that device and site in the period (browsers drop
spare connections too), or when the same device and site also sent an alert. A site rejected by SUGGEST_DEVICES
devices or more is suggested for "Don't inspect" (an administrator confirms it, with a reason).
"""
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import admin_user, audit, current_user

LIKELY_MIN = 3
SUGGEST_DEVICES = 3
MANY_SITES = 3          # a device rejecting our certificate on this many sites probably lacks the CA itself
HOURS = 24
router = APIRouter(prefix="/api/inspection/rejections")


def count(events, now: float, hours: int = HOURS) -> dict:
    """{"devices": ip -> {"count", "sites": site -> {"certain", "likely", "count", "evidence", "last"}, "many"},
    "sites": site -> {"devices": [ip...], "count", "last"}} for the last `hours`, only what counts."""
    since = now - hours * 3600
    raw: dict = {}
    for e in events:
        if e.action != "untrusted" or e.t < since or e.how not in ("certain", "likely"):
            continue
        r = raw.setdefault((e.client, e.site), {"certain": 0, "likely": 0, "evidence": None, "last": 0})
        r[e.how] += 1
        if e.how == "certain" or not r["evidence"]:   # an alert is the better evidence
            r["evidence"] = e.detail
        r["last"] = max(r["last"], e.t)
    devices: dict = {}
    sites: dict = {}
    for (ip, site), r in raw.items():
        if not r["certain"] and r["likely"] < LIKELY_MIN:
            continue   # a few hang-ups alone: as likely a cancelled spare connection
        n = r["certain"] + r["likely"]
        r["count"], r["sure"] = n, bool(r["certain"])
        dv = devices.setdefault(ip, {"count": 0, "sites": {}, "last": 0})
        dv["count"] += n
        dv["sites"][site] = r
        dv["last"] = max(dv["last"], r["last"])
        st = sites.setdefault(site, {"devices": [], "count": 0, "last": 0, "sure": False})
        st["devices"].append(ip)
        st["count"] += n
        st["last"] = max(st["last"], r["last"])
        st["sure"] = st["sure"] or r["sure"]
    for dv in devices.values():
        dv["many"] = sum(1 for r in dv["sites"].values() if r["sure"]) >= MANY_SITES
    return {"devices": devices, "sites": sites}


def _exempt() -> set[str]:
    from . import inspection
    d = inspection.load()
    return {x.lower() for x in d.get("exempt") or []}


def summary(now: float | None = None) -> dict:
    from .activity import STORE
    now = now or time.time()
    c = count(STORE.snapshot(), now)
    ex = _exempt()
    for site, st in c["sites"].items():
        st["suggest"] = len(st["devices"]) >= SUGGEST_DEVICES and not any(site == x or site.endswith("." + x) for x in ex)
    return c


def for_device(ip: str, now: float | None = None) -> dict | None:
    """This device's rejections in the last day, for its page: count, sites (most first) with the evidence, and
    whether it rejects so many sites that it probably does not trust the inspection CA at all."""
    d = summary(now)["devices"].get(ip)
    if not d:
        return None
    sites = sorted(d["sites"].items(), key=lambda kv: -kv[1]["count"])
    return {"count": d["count"], "many": d["many"], "last": d["last"],
            "sites": [{"site": s, "count": r["count"], "sure": r["sure"], "evidence": r["evidence"]} for s, r in sites[:10]]}


def box_alert(now: int) -> list[dict]:
    """One wall (and email) line for all of them, never one per event."""
    try:
        c = summary(now)
    except Exception as e:   # noqa: BLE001 - the wall still shows the rest
        print(f"certreject: {e!r}", flush=True)
        return []
    if not c["devices"]:
        return []
    last = max(d["last"] for d in c["devices"].values())
    return [{"id": "inspect|rejected", "kind": "cert_rejected", "level": "warning", "devices": len(c["devices"]),
             "sites": len(c["sites"]), "suggest": sum(1 for s in c["sites"].values() if s["suggest"]),
             "count": sum(d["count"] for d in c["devices"].values()), "first": last, "last": last}]


@router.get("")
def get_rejections(user: str = Depends(current_user)):
    from .devices import Ident
    c = summary()
    ident = Ident()
    names = {ip: ident.admin_name(ip) or ident.auto_name(ip) for ip in c["devices"]}
    sites = sorted(({"site": s, **{k: v for k, v in st.items()}} for s, st in c["sites"].items()),
                   key=lambda x: (-len(x["devices"]), -x["count"]))
    devices = sorted(({"ip": ip, "name": names.get(ip), "count": d["count"], "many": d["many"],
                       "sites": sorted(d["sites"], key=lambda s: -d["sites"][s]["count"])[:5]}
                      for ip, d in c["devices"].items()), key=lambda x: -x["count"])
    return {"sites": sites[:100], "devices": devices[:100], "hours": HOURS, "suggest_at": SUGGEST_DEVICES,
            "likely_min": LIKELY_MIN}


class Exempt(BaseModel):
    site: str = Field(max_length=253)
    reason: str = Field(min_length=10, max_length=300)


@router.post("/exempt")
def add_exempt(body: Exempt, user: str = Depends(admin_user)):
    """Don't inspect a site (added to the exemption list), confirmed by an administrator with a reason."""
    from . import inspection
    site = body.site.strip().lower().strip(".")
    if not inspection.NAME.match(site):
        raise HTTPException(422, "Not a site name.")
    reason = " ".join(body.reason.split())
    if len(reason) < 10:
        raise HTTPException(422, "Say why (at least 10 characters): it goes to the Admin log.")
    d = inspection.load()
    if site in d.get("exempt", []):
        return {"exempt": d["exempt"]}
    d["exempt"] = list(d.get("exempt") or []) + [site]
    inspection.save(d)
    audit(user, "settings", what="https-inspection", changed=["exempt"], added=site, reason=reason,
          source="rejected certificate")
    return {"exempt": d["exempt"]}
