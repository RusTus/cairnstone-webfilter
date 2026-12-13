"""Lookups made through a DNS server that looks up for others (a domain controller, a NAS): credited to the device
that asked.

PCs ask the domain controller, and the domain controller asks the internet, so the filter sees the domain
controller's lookups, not the PC's. Here each such lookup is matched with the connection that followed it: the first
device (not a resolver) that, from 2 seconds before to 30 seconds after, connected to that name (or a parent or a
child of it, never above the registrable domain: example.co.uk, not co.uk; someone.cloudns.net, not cloudns.net) or,
less surely, to one of the addresses in the answer. Only the web interface does this, over the logs it already reads:
nothing is added to the DNS path or to wsa-dns, and the index is bounded.

Each credited lookup becomes the device's own (Event.client), with via (the resolver), match ("name" or "ip") and gap
(seconds). A lookup nobody can be matched to stays the resolver's, with match "unknown" ("via resolver, PC unknown"):
a name that does not exist, a lookup with no connection after it, or data hidden in DNS with nothing else sent. A PC
that already knows the address (its own cache) does not ask again, and the domain controller answers a second PC from
its cache without asking out: only the first lookup is seen.
"""
import dataclasses
import threading
import time
from bisect import bisect_left
from collections import Counter, defaultdict

from .activity import Event
from .psl import registrable

BEFORE, AFTER = 2, 30     # seconds around the lookup in which a connection counts
MAX_INDEX = 200_000       # connections indexed at most (the newest)
MAX_CREDIT = 5            # devices credited with one lookup at most
EVERY = 30                # seconds a result is reused

_lock = threading.Lock()
_cache: dict = {"at": 0.0, "key": None, "out": None}


def _is_ip(s: str) -> bool:
    return bool(s) and (s[0].isdigit() and s.replace(".", "").isdigit() or ":" in s)


def index(events, resolvers) -> tuple[dict, dict]:
    """Connections of devices other than the resolvers, newest MAX_INDEX: by registrable domain [(t, client, site)]
    and by server address [(t, client)], each sorted by time."""
    by_reg: dict = defaultdict(list)
    by_ip: dict = defaultdict(list)
    regs: dict = {}
    n = 0
    for e in reversed(events):
        if e.kind != "conn" or e.client in resolvers:
            continue
        n += 1
        if n > MAX_INDEX:
            break
        site = (e.site or "").lower().rstrip(".")
        if site and site != "?" and not _is_ip(site):
            r = regs.get(site)
            if r is None:
                r = regs[site] = registrable(site)
            by_reg[r].append((e.t, e.client, site))
        if e.server:
            by_ip[e.server].append((e.t, e.client))
    for x in (*by_reg.values(), *by_ip.values()):
        x.sort()
    return by_reg, by_ip


def matches(e: Event, by_reg: dict, by_ip: dict) -> list[tuple[str, str, int]]:
    """[(client, "name" | "ip", gap seconds)] for one resolver lookup: name matches first, then the nearest."""
    q = (e.site or "").lower().rstrip(".")
    best: dict = {}

    def note(c: str, how: str, gap: int):
        b = best.get(c)
        if b is None or (how == "name" and b[0] == "ip") or (how == b[0] and abs(gap) < abs(b[1])):
            best[c] = (how, gap)

    if q:
        rows = by_reg.get(registrable(q), ())
        i = bisect_left(rows, (e.t - BEFORE,))
        while i < len(rows) and rows[i][0] <= e.t + AFTER:
            t, c, site = rows[i]
            if site == q or q.endswith("." + site) or site.endswith("." + q):
                note(c, "name", t - e.t)
            i += 1
    for a in e.answers or ():
        rows = by_ip.get(a, ())
        i = bisect_left(rows, (e.t - BEFORE,))
        while i < len(rows) and rows[i][0] <= e.t + AFTER:
            note(rows[i][1], "ip", rows[i][0] - e.t)
            i += 1
    out = sorted(((c, how, gap) for c, (how, gap) in best.items()), key=lambda x: (x[1] != "name", abs(x[2]), x[0]))
    return out[:MAX_CREDIT]


def credit(events, resolvers) -> list:
    """The events with each resolver's lookup replaced by the same lookup credited to the device(s) that asked (or
    kept as the resolver's, marked unknown). Other events as they are."""
    if not resolvers:
        return list(events)
    by_reg, by_ip = index(events, resolvers)
    out = []
    for e in events:
        if e.kind != "dns" or e.client not in resolvers:
            out.append(e)
            continue
        m = matches(e, by_reg, by_ip)
        if not m:
            out.append(dataclasses.replace(e, via=e.client, match="unknown"))
            continue
        for c, how, gap in m:
            out.append(dataclasses.replace(e, client=c, via=e.client, match=how, gap=gap))
    return out


def credited(events) -> list:
    """credit() with the resolvers from the Threat detection settings, reused for up to EVERY seconds."""
    from .detect import resolver_set
    rs = resolver_set()
    if not rs:
        return events
    now = time.monotonic()
    key = (len(events), events[-1].t if events else 0, rs)
    with _lock:
        k = _cache["key"]
        if _cache["out"] is not None and k and k[2] == rs and (k == key or now - _cache["at"] < EVERY):
            return _cache["out"]
    out = credit(events, rs)
    with _lock:
        _cache.update(at=now, key=key, out=out)
    return out


def reset() -> None:
    with _lock:
        _cache.update(at=0.0, key=None, out=None)


# ---- intrusion alerts (ids.py): a resolver's lookup that tripped a rule ----
_ids: dict = {"at": 0.0, "rs": None, "idx": None, "asked": None}


def _ids_state(rs: frozenset):
    """(by_reg, by_ip, asked) from the activity log, rebuilt at most every EVERY seconds. asked: the resolvers'
    lookups {client: [(t, name, answers)]} sorted by time."""
    now = time.monotonic()
    with _lock:
        if _ids["idx"] is not None and _ids["rs"] == rs and now - _ids["at"] < EVERY:
            return _ids["idx"][0], _ids["idx"][1], _ids["asked"]
    from .activity import STORE
    events = STORE.snapshot()
    by_reg, by_ip = index(events, rs)
    asked: dict = defaultdict(list)
    for e in events:
        if e.kind == "dns" and e.client in rs:
            asked[e.client].append((e.t, (e.site or "").lower().rstrip("."), e.answers))
    for x in asked.values():
        x.sort(key=lambda r: r[0])
    with _lock:
        _ids.update(at=now, rs=rs, idx=(by_reg, by_ip), asked=asked)
    return by_reg, by_ip, asked


def for_alert(dev: str, qname: str | None, t: int, rs: frozenset | None = None) -> tuple[list, str | None]:
    """An intrusion alert on a resolver's lookup: ([(client, how, gap)], the name looked up). The name comes from the
    alert (Suricata's DNS details) or, without it, from the resolver's one lookup in the activity log within 2
    seconds; the addresses answered from the activity log."""
    if rs is None:
        from .detect import resolver_set
        rs = resolver_set()
    if dev not in rs:
        return [], qname
    by_reg, by_ip, asked = _ids_state(rs)
    rows = asked.get(dev, ())
    i = bisect_left(rows, (t - BEFORE,))
    near = []
    while i < len(rows) and rows[i][0] <= t + BEFORE:
        near.append(rows[i])
        i += 1
    q = (qname or "").lower().rstrip(".")
    if not q:
        names = {r[1] for r in near}
        if len(names) != 1:
            return [], None
        q = names.pop()
    answers = tuple(a for r in near if r[1] == q for a in (r[2] or ()))
    e = Event(t, "dns", dev, q, "pass", None, None, None, None, answers=answers or None)
    return matches(e, by_reg, by_ip), q


# ---- which devices look up for others ----
SERVERS_MIN = 10          # different DNS servers asked in the day: it looks names up itself (root, TLD, the domain's)


def suggest(events, listed, dcs: dict, own: list[str]) -> list[dict]:
    """Devices that look like DNS servers for others, not yet listed: [{ip, why}]. dcs: domain controllers' addresses
    -> name; own: the DNS servers this box itself uses."""
    servers: dict = defaultdict(set)
    names: Counter = Counter()
    for e in events:
        if e.kind != "dns":
            continue
        if e.server and len(servers[e.client]) <= SERVERS_MIN:
            servers[e.client].add(e.server)
        names[e.client] += 1
    out: dict = {}
    for ip, name in dcs.items():
        out[ip] = f"domain controller {name}" if name else "domain controller"
    for ip in own:
        out.setdefault(ip, "this box's own DNS server")
    for ip, s in servers.items():
        if len(s) >= SERVERS_MIN:
            out.setdefault(ip, f"asks {SERVERS_MIN}+ different DNS servers itself ({names[ip]} lookups seen)")
    return [{"ip": ip, "why": why} for ip, why in sorted(out.items()) if ip not in listed]
