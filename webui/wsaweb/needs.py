"""What a site needed: the other names it called while its pages loaded (blocked or let through), so a site that
opens blank or half broken can be fixed in one go, and its path can be followed.

- certain: the filter saw a page of the site ask for the name (Referer/Origin, inspected HTTPS or the proxy): the
  filter's `needs` on its local socket, kept a week in memory, with how often each was blocked;
- likely: the same device looked a name up or connected within a few seconds of opening the site (Activity);
- the timeline: a device's last visit in order, each name with its result and what decides it today (explain).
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
    """From the filter: the other names the site's pages asked for, with how often blocked; None when it is not
    answering (or too old to know)."""
    from .explain import _socket
    try:
        d = _socket(f"needs {site}")
    except HTTPException:
        return None
    if "parts" not in d:
        return None
    out = []
    for p in d["parts"]:
        if isinstance(p, dict) and isinstance(p.get("host"), str) and SITE.match(p["host"]):
            n = int(p.get("count") or 0)
            # (a filter from before allowed calls were kept only listed blocked ones)
            out.append({"host": p["host"], "last": int(p.get("last") or 0), "count": n,
                        "blocked": int(p["blocked"]) if "blocked" in p else n})
    return out


def _is_name(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


def nearby(events, site: str, client: str | None = None, secs: int = LIKELY_SECS) -> tuple[list[dict], int, list[dict]]:
    """Other names a device looked up or connected to right after opening `site` (blocked or not). Returns (names,
    visits, the last visit's timeline): each name with how many visits it followed, how many of those it was
    blocked, when last, its category and how many devices. The timeline (with `client` only) is the last visit in
    order: the site's own names and the others, each with its first result."""
    from .activity import BLOCKED
    base = base_domain(site)
    opened: dict[str, int] = {}  # device -> when it last reached the site
    visit_no: dict[str, int] = {}  # device -> which visit that was (a name counts once per visit)
    visits = 0
    got: dict[str, dict] = {}
    counted: set = set()
    timeline: list[dict] = []
    for e in sorted(events, key=lambda e: e.t):
        if client and e.client != client:
            continue
        if not e.site or e.kind == "end" or not _is_name(e.site):
            continue
        host = e.site.rstrip(".").lower()
        blocked = e.action in BLOCKED
        own = base_domain(host) == base
        if own and not blocked:
            if e.t - opened.get(e.client, -10**9) > secs * 6:  # a new visit after a quiet minute
                visits += 1
                visit_no[e.client] = visits
                if client:
                    timeline = []
            opened[e.client] = e.t
        if e.t - opened.get(e.client, -10**9) > secs:
            continue
        if client:
            row = next((r for r in timeline if r["host"] == host), None)
            if row is None and len(timeline) < 80:
                timeline.append({"t": e.t, "host": host, "own": own, "action": e.action, "category": e.category,
                                 "group": e.group, "blocked": blocked})
            elif row is not None and blocked and not row["blocked"]:  # the worst result counts
                row.update(action=e.action, category=e.category, blocked=True)
        if own:
            continue
        g = got.setdefault(host, {"host": host, "visits": 0, "blocked": 0, "last": 0, "category": None,
                                  "devices": set(), "group": None})
        key = (host, e.client, visit_no.get(e.client))
        if key not in counted:
            counted.add(key)
            g["visits"] += 1
            g["blocked"] += blocked
        elif blocked and (key, "b") not in counted:
            g["blocked"] += 1
        if blocked:
            counted.add((key, "b"))
        if e.t >= g["last"]:
            g["last"], g["group"] = e.t, e.group
        if blocked or not g["category"]:
            g["category"] = e.category or g["category"]
        g["devices"].add(e.client)
    out = sorted(got.values(), key=lambda g: (-g["blocked"], -g["visits"], -g["last"], g["host"]))[:LIKELY_MAX]
    for g in out:
        g["devices"] = len(g["devices"])
        g["blocked"] = min(g["blocked"], g["visits"])
    return out, visits, timeline


def said(d: dict) -> str:
    """One line from the filter's steps (explain): what decided it."""
    from .summary import NAMES

    def cat(c):
        return NAMES.get(c) or str(c).replace("_", " ").capitalize()
    steps = {x.get("step"): x for x in d.get("steps") or []}
    g = d.get("group") or ""
    who = f" (policy {g})" if g else ""
    a = steps.get("allow") or {}
    if a.get("result") == "stop":
        o = a.get("overrides")
        return f"Allowed by Always allow {a.get('entry')}" + (f", overriding the {cat(o)} block" if o else "") + who
    for name, text in (("captive", "Blocked: sign-in check page"), ("deny", "Blocked by Always block {entry}"),
                       ("doh", "Blocked: encrypted DNS ({entry})"), ("allow_only", "Blocked: only listed sites are allowed"),
                       ("limit", "Blocked: time limit ({category})")):
        x = steps.get(name) or {}
        if x.get("result") == "stop":
            return text.format(entry=x.get("entry"), category=x.get("category")) + who
    x = steps.get("app") or {}
    if x.get("result") == "stop":
        return (f"Allowed: {x.get('app')} is protected" if x.get("protected") else f"Blocked: the {x.get('app')} app") + who
    x = steps.get("categories") or {}
    v = d.get("verdict")
    if x.get("result") == "stop":
        how = {"warn": "Warning page", "monitor": "Allowed (monitored)", "audit": "Would be blocked (audit)"}.get(
            d.get("kind") or v, "Blocked")
        return f"{how}: {cat(x.get('category'))} category ({x.get('entry')})" + who
    if x.get("category"):
        return f"Allowed: in {cat(x.get('category'))}, which this group does not block" + who
    return ("Allowed: on no list" if v in ("allow", "allowlisted") else f"{v}") + who


def why_each(client: str, hosts: list[str]) -> dict[str, str]:
    """What decides each name for the device today (the filter's explain), up to 40 names."""
    from .explain import _socket
    out: dict[str, str] = {}
    for h in hosts[:40]:
        try:
            d = _socket(f"explain {client} {h}")
        except HTTPException:
            break  # the filter is not answering: no more waiting on it
        if "steps" in d:
            out[h] = said(d)
    return out


@router.get("")
def needs(site: str = Query(min_length=1, max_length=253), client: str | None = Query(None, max_length=45),
          _: str = Depends(any_user)):
    from . import inspection
    from .activity import BLOCKED, STORE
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
    near, visits, timeline = nearby(events, site, client)
    # what Activity knows of each certain name: its category and group (the last block, else the last seen)
    seen: dict[str, object] = {}
    want = {p["host"] for p in sure or []}
    for e in events:
        if e.site in want and (e.action in BLOCKED or e.site not in seen or seen[e.site].action not in BLOCKED):
            seen[e.site] = e
    for p in sure or []:
        e = seen.get(p["host"])
        p["category"], p["group"] = (e.category, e.group) if e else (None, None)
    asked = {p["host"] for p in sure or []}
    near = [m for m in near if m["host"] not in asked]
    for r in timeline:
        r["asked"] = r["host"] in asked
    conf = inspection.load()
    never = [*(conf.get("exempt") or []), *(inspection.BUILT_IN if conf.get("built_in", True) else [])]
    for p in [*(sure or []), *near, *timeline]:
        p["never_inspect"] = any(p["host"] == n or p["host"].endswith("." + n) for n in never)
    why = {}
    if client:
        hosts = list(dict.fromkeys([*(r["host"] for r in timeline), *(p["host"] for p in sure or [] if p["blocked"]),
                                    *(p["host"] for p in near if p["blocked"])]))
        why = why_each(client, hosts)
    # the site itself: offered for Don't inspect too (when it is the one failing, no helper fixes it)
    self_never = any(site == n or site.endswith("." + n) for n in never)
    return {"site": site, "client": client, "certain": sure or [], "filter": sure is not None, "likely": near,
            "visits": visits, "timeline": timeline, "why": why, "secs": LIKELY_SECS, "t": int(time.time()),
            "inspecting": bool(conf.get("enabled")) and not self_never, "never_inspect": self_never}


def which(events, pairs: list[tuple[str, str]], secs: int = LIKELY_SECS) -> set[tuple[str, str]]:
    """Of (device, site) pairs, those where the device reached another site (blocked or not) right after opening
    the site: something to show in What it needed (one pass)."""
    want: dict[str, set[str]] = {}
    for c, s in pairs:
        want.setdefault(c, set()).add(base_domain(s))
    opened: dict[tuple[str, str], int] = {}
    hit: set[tuple[str, str]] = set()
    from .activity import BLOCKED
    for e in sorted((e for e in events if e.client in want and e.site and e.kind != "end"), key=lambda e: e.t):
        if not _is_name(e.site):
            continue
        b = base_domain(e.site)
        if b in want[e.client] and e.action not in BLOCKED:
            opened[(e.client, b)] = e.t
            continue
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
