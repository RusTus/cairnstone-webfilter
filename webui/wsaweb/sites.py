"""Sites: which network is this box's, and what only passes through it.

A company with several sites (one box at each) joined by site-to-site VPNs sees the other sites' traffic cross
each box. That traffic is never filtered: it passes through, its lookups are logged as "through" (kept apart in
Activity with who is signed in there, left out of reports and alerts; the Users page shows those people on request).

  Other sites   the domain controller script sends Active Directory's Sites and Subnets; the admin picks this
                box's site once, and every other site's subnets pass through (new subnets in AD follow).
  Don't filter  the admin's own list: single addresses or subnets, each with a note ("Hangar", "Backups").

Both are written to the filter's settings as [[through]] tables (label + subnets).
"""
import ipaddress
import json
import os
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, current_user

SITES_FILE = os.path.join(STATE_DIR, "sites.json")
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
router = APIRouter(prefix="/api/sites")
_LOCK = threading.Lock()
_APPLY = threading.Lock()


def load() -> dict:
    try:
        with open(SITES_FILE) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    if not isinstance(d, dict):
        d = {}
    d.setdefault("site", "")
    d.setdefault("through", [])
    return d


def _save(d: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".sites-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, SITES_FILE)


def ad_sites() -> dict:
    """{sites: {name: [subnets]}, t, dc} as the domain controllers last sent it ({} before any)."""
    from .users import ad_sites as get
    return get()


def _net(text: str):
    return ipaddress.ip_network(text.strip(), strict=False)


def elsewhere(d: dict | None = None, ad: dict | None = None) -> list[tuple[str, object]]:
    """(site name, subnet) of every other AD site, once this box's site is chosen."""
    d = d or load()
    ad = ad if ad is not None else ad_sites()
    sites = (ad or {}).get("sites") or {}
    if not d["site"] or d["site"] not in sites:
        return []
    out = []
    for name, nets in sorted(sites.items()):
        if name == d["site"]:
            continue
        for n in nets:
            try:
                out.append((name, _net(n)))
            except ValueError:
                pass
    return out


def nets() -> tuple[list, list]:
    """(other sites' (name, subnet) pairs, this site's subnets): read once, then `at_other_site` per address."""
    d, ad = load(), ad_sites()
    own = []
    for n in ((ad or {}).get("sites") or {}).get(d["site"], []) if d["site"] else []:
        try:
            own.append(_net(n))
        except ValueError:
            pass
    return elsewhere(d, ad), own


def at_other_site(ip: str, others: list, own: list) -> str | None:
    """The other site an address belongs to (its most specific subnet), or None (this site, or no sites).
    A more specific subnet of this box's own site inside another site's wins."""
    if not others:
        return None
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    best = None
    for name, n in others:
        if n.version == a.version and a in n and (best is None or n.prefixlen > best[1].prefixlen):
            best = (name, n)
    if best and any(n.version == a.version and a in n and n.prefixlen > best[1].prefixlen for n in own):
        return None
    return best[0] if best else None


def through_tables(d: dict | None = None, ad: dict | None = None) -> list[dict]:
    """The filter's [[through]] tables: the admin's list (by note) then the other sites."""
    d = d or load()
    out: dict[str, list[str]] = {}
    for x in d["through"]:
        out.setdefault(x.get("note") or "Not filtered", []).append(x["net"])
    for name, n in elsewhere(d, ad):
        out.setdefault(name, []).append(str(n))
    return [{"name": k, "subnets": v} for k, v in out.items()]


def apply() -> None:
    """Write the [[through]] tables into the filter's settings when they changed (checked by the filter)."""
    from . import policy
    with _APPLY:
        tables = through_tables()
        with policy._LOCK:
            cfg, _ = policy._read()
            if (cfg.get("through") or []) == tables:
                return
            cfg.pop("through", None)
            if tables:
                cfg["through"] = tables
            r = policy._write(cfg)
        if r.returncode != 0:
            raise HTTPException(500, "Saved, but the filter did not reload: " + r.stderr.strip()[-300:])


def apply_later() -> None:
    """After the domain controllers sent new sites: update the filter in the background."""
    def run():
        try:
            apply()
        except Exception as e:  # noqa: BLE001 - logged, tried again at the next report
            print(f"sites: {getattr(e, 'detail', e)}", flush=True)
    threading.Thread(target=run, daemon=True).start()


# ---- web ----
class Through(BaseModel):
    net: str = Field(max_length=64)
    note: str = Field("", max_length=64)


class SitesIn(BaseModel):
    site: str = Field("", max_length=64)
    through: list[Through] = Field(default_factory=list, max_length=200)


@router.get("")
def get_sites(user: str = Depends(current_user)):
    d, ad = load(), ad_sites()
    return {"site": d["site"], "through": d["through"], "ad": ad,
            "passing": through_tables(d, ad)}


@router.put("")
def put_sites(body: SitesIn, user: str = Depends(admin_user)):
    ad = ad_sites()
    site = body.site.strip()
    if site and site not in ((ad or {}).get("sites") or {}):
        raise HTTPException(422, "That site is not in Active Directory's Sites and Subnets.")
    through, seen = [], set()
    for x in body.through:
        if not x.net.strip():
            continue
        try:
            n = _net(x.net)
        except ValueError:
            raise HTTPException(422, f"Not an address or subnet: {x.net.strip()[:64]}")
        if n.prefixlen == 0:
            raise HTTPException(422, "That would let everything through unfiltered. Use the main switch (Audit) instead.")
        note = " ".join(x.note.split())
        if any(c in note for c in '"\\\n'):
            raise HTTPException(422, "A note cannot hold quotes or backslashes.")
        if str(n) not in seen:
            seen.add(str(n))
            through.append({"net": str(n), "note": note})
    with _LOCK:
        d = load()
        before = dict(d)
        d.update(site=site, through=through)
        _save(d)
    try:
        apply()
    except HTTPException:
        with _LOCK:
            _save(before)
        raise
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "what": "sites", "site": site,
                                "through": through}) + "\n")
    except OSError:
        pass
    return get_sites(user)
