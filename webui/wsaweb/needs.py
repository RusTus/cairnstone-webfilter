"""What a site needed: the other names that were blocked while its pages loaded, so a site that opens blank or half
broken can be fixed in one go.

Two kinds, shown apart:
- certain: the filter saw a page of the site ask for the name (Referer/Origin, inspected HTTPS or the proxy) and
  blocked it (the filter's `needs` on its local socket, kept a week in memory);
- likely: the same device had a lookup or connection blocked within a few seconds of opening the site (Activity).
"""
import ipaddress
import re
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .auth import any_user

router = APIRouter(prefix="/api/needs")

SITE = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?)+$")
LIKELY_SECS = 10  # a blocked name this soon after the site (same device) may be one of its parts
LIKELY_MAX = 25


def base_domain(name: str) -> str:
    """The filter's base_domain: the last two labels, or three for names like example.co.uk."""
    labels = name.rstrip(".").lower().split(".")
    k = 3 if len(labels) >= 3 and len(labels[-1]) == 2 and len(labels[-2]) <= 3 else 2
    return ".".join(labels[-k:])


def certain(site: str) -> list[dict] | None:
    """From the filter; None when it is not answering (or too old to know)."""
    from .explain import _socket
    try:
        d = _socket(f"needs {site}")
    except HTTPException:
        return None
    if "parts" not in d:
        return None
    return [{"host": p["host"], "last": int(p.get("last") or 0), "count": int(p.get("count") or 0)}
            for p in d["parts"] if isinstance(p, dict) and isinstance(p.get("host"), str) and SITE.match(p["host"])]


def likely(events, site: str, client: str | None = None, secs: int = LIKELY_SECS) -> tuple[list[dict], int]:
    """Blocked names right after a device opened `site` (events oldest first). Returns (names, visits): each name
    with how many of the visits it followed, when last, its category and how many devices."""
    from .activity import BLOCKED
    base = base_domain(site)
    opened: dict[str, int] = {}  # device -> when it last reached the site
    visit_no: dict[str, int] = {}  # device -> which visit that was (a name counts once per visit)
    visits = 0
    got: dict[str, dict] = {}
    counted: set = set()
    for e in sorted(events, key=lambda e: e.t):
        if client and e.client != client:
            continue
        if not e.site or e.kind == "end":
            continue
        b = base_domain(e.site)
        if b == base:
            if e.action not in BLOCKED:
                if e.t - opened.get(e.client, -10**9) > secs * 6:  # a new visit after a quiet minute
                    visits += 1
                    visit_no[e.client] = visits
                opened[e.client] = e.t
            continue
        if e.action not in BLOCKED or e.t - opened.get(e.client, -10**9) > secs:
            continue
        try:
            ipaddress.ip_address(e.site)
            continue  # an address is not something to allow by name
        except ValueError:
            pass
        host = e.site.rstrip(".").lower()
        g = got.setdefault(host, {"host": host, "visits": 0, "last": 0, "category": None, "devices": set(), "group": None})
        if (host, visit_no.get(e.client)) not in counted:
            counted.add((host, visit_no.get(e.client)))
            g["visits"] += 1
        if e.t >= g["last"]:
            g["last"], g["category"], g["group"] = e.t, e.category, e.group
        g["devices"].add(e.client)
    out = sorted(got.values(), key=lambda g: (-g["visits"], -g["last"], g["host"]))[:LIKELY_MAX]
    for g in out:
        g["devices"] = len(g["devices"])
    return out, visits


@router.get("")
def needs(site: str = Query(min_length=1, max_length=253), client: str | None = Query(None, max_length=45),
          _: str = Depends(any_user)):
    from . import inspection
    from .activity import STORE
    site = site.strip().lower().rstrip(".")
    if "://" in site:
        site = site.split("://", 1)[1]
    site = site.split("/", 1)[0].split(":", 1)[0]
    if not SITE.match(site):
        raise HTTPException(422, "Give a site name, like example.com.")
    if client:
        try:
            client = str(ipaddress.ip_address(client))
        except ValueError:
            raise HTTPException(422, "Bad device address.")
    events = STORE.snapshot()
    sure = certain(site)
    maybe, visits = likely(events, site, client)
    # what Activity knows of each certain name: its category, group, and the last block
    last_block: dict[str, object] = {}
    from .activity import BLOCKED
    want = {p["host"] for p in sure or []}
    for e in events:
        if e.site in want and e.action in BLOCKED:
            last_block[e.site] = e
    for p in sure or []:
        e = last_block.get(p["host"])
        p["category"], p["group"] = (e.category, e.group) if e else (None, None)
    sure_hosts = {p["host"] for p in sure or []}
    maybe = [m for m in maybe if m["host"] not in sure_hosts]
    conf = inspection.load()
    never = [*(conf.get("exempt") or []), *(inspection.BUILT_IN if conf.get("built_in", True) else [])]
    for p in [*(sure or []), *maybe]:
        p["never_inspect"] = any(p["host"] == n or p["host"].endswith("." + n) for n in never)
    return {"site": site, "client": client, "certain": sure or [], "filter": sure is not None, "likely": maybe,
            "visits": visits, "secs": LIKELY_SECS, "t": int(time.time())}


def which(events, pairs: list[tuple[str, str]], secs: int = LIKELY_SECS) -> set[tuple[str, str]]:
    """Of (device, site) pairs, those with anything blocked right after the device opened the site (one pass)."""
    from .activity import BLOCKED
    want: dict[str, set[str]] = {}
    for c, s in pairs:
        want.setdefault(c, set()).add(base_domain(s))
    opened: dict[tuple[str, str], int] = {}
    hit: set[tuple[str, str]] = set()
    for e in sorted((e for e in events if e.client in want and e.site and e.kind != "end"), key=lambda e: e.t):
        b = base_domain(e.site)
        if e.action not in BLOCKED:
            if b in want[e.client]:
                opened[(e.client, b)] = e.t
            continue
        if any(ch.isalpha() for ch in e.site.rsplit(".", 1)[-1]):  # a name, not an address
            for wb in want[e.client]:
                if wb != b and e.t - opened.get((e.client, wb), -10**9) <= secs:
                    hit.add((e.client, wb))
    return {(c, s) for c, s in pairs if (c, base_domain(s)) in hit}


class Pairs(BaseModel):
    pairs: list[tuple[str, str]] = Field(default=[], max_length=500)


@router.post("/which")
def needs_which(body: Pairs, _: str = Depends(any_user)):
    """Which of these (device, site) pairs have something to show in What it needed, so the button shows only there."""
    from .activity import STORE
    pairs = [(c, s.lower().rstrip(".")) for c, s in body.pairs if SITE.match(s.lower().rstrip("."))]
    have = which(STORE.snapshot(), pairs)
    sure: dict[str, bool] = {}
    down = False
    for c, s in pairs:
        b = base_domain(s)
        if b not in sure and len(sure) < 200 and not down:
            got = certain(b)
            down = got is None  # the filter is not answering: no more waiting on it
            sure[b] = bool(got)
        if sure.get(b):
            have.add((c, s))
    return {"have": sorted(f"{c} {s}" for c, s in have)}
