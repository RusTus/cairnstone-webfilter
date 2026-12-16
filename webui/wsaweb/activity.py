"""Activity: the filter's DNS log (dns.jsonl) and connection log (flows.jsonl), read as they grow.

Recent events are kept in memory (newest last) for the dashboard and the activity search. This is the
first version; a proper activity store (indexed, long retention) replaces it later.
"""
import json
import os
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass

from fastapi import APIRouter, Depends, Query

from .auth import current_user

LOG_DIR = os.environ.get("WSA_LOG_DIR", "/var/log/wsa")
MAX_EVENTS = int(os.environ.get("WSA_MAX_EVENTS", "200000"))
FIRST_READ = 64 * 1024 * 1024  # on start, read at most the last 64 MB of each log

router = APIRouter(prefix="/api/activity")


# blocked; would have been blocked (audit only); or a warning page shown (warn mode)
BLOCKED = ("block", "audit", "warn")

@dataclass(slots=True)
class Event:
    t: int
    kind: str  # "dns" (lookup), "conn" (connection seen), "end" (connection ended, with usage)
    client: str
    site: str
    action: str  # pass / block / safesearch / ech-stripped / canary / allow / end
    category: str | None
    group: str | None
    server: str | None
    detail: str | None  # DNS: record type; connection: protocol
    bytes_up: int = 0
    bytes_down: int = 0
    secs: int = 0
    search: str | None = None  # what was searched for (inspected HTTPS, search engines' result pages)
    app: str | None = None  # the app recognised (apps.json id)
    how: str | None = None  # how: "name" (site name), "greeting" (protocol), "port" (rough)
    file: str | None = None  # a download a rule caught: its file name
    virus: str | None = None  # a file the virus scanner caught: the virus's name
    answers: tuple | None = None  # DNS, a resolver's lookup only (detect.py "resolvers"): the addresses answered
    via: str | None = None  # a resolver's lookup credited to the device that asked (via.py): the resolver
    match: str | None = None  # ...how: "name" (it connected to that name), "ip" (to an address answered), "unknown"
    gap: int = 0  # ...seconds from the lookup to that connection

    def as_dict(self) -> dict:
        return {k: getattr(self, k) for k in self.__slots__}


# actions whose lines carry no category (the reason, if any, is in "error")
NOT_A_CATEGORY = ("bad-certificate", "untrusted")


def _resolvers() -> frozenset:
    from .detect import resolver_set
    return resolver_set()


def _is_ip(a: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(a)
        return True
    except ValueError:
        return False


def parse_line(kind: str, line: str) -> Event | None:
    try:
        d = json.loads(line)
        if kind == "dns":
            app = d.get("app")
            ans = None
            if d["client"] in _resolvers() and isinstance(d.get("answers"), list):
                ans = tuple(a for a in d["answers"][:16] if isinstance(a, str) and _is_ip(a))[:8] or None
            return Event(int(d["t"]), "dns", d["client"], d["name"], d["action"], d.get("category"),
                         d.get("group"), d.get("server"), d.get("type"),
                         app=app if isinstance(app, str) else None, how="name" if isinstance(app, str) else None,
                         answers=ans)
        site = d.get("sni") or d.get("server") or "?"
        if d.get("action") == "end":
            return Event(int(d["t"]), "end", d["client"], site, "end", None, d.get("group"),
                         d.get("server"), d.get("proto"), int(d.get("bytes_up", 0)),
                         int(d.get("bytes_down", 0)), int(d.get("secs", 0)))
        if d.get("action") == "untrusted":   # the device rejected the inspection certificate (certreject.py)
            c = d.get("certainty")
            return Event(int(d["t"]), "conn", d["client"], site, "untrusted", None, d.get("group"), None,
                         str(d.get("error") or "")[:120] or None, how=c if c in ("certain", "likely") else None)
        q = d.get("search")
        cat = d.get("category")
        if d.get("action") in NOT_A_CATEGORY or (isinstance(cat, str) and " " in cat):
            cat = None   # older filters wrote a certificate error here; a category is a list's name (no spaces)
        return Event(int(d["t"]), "conn", d["client"], site, d["action"], cat,
                     d.get("group"), d.get("server"), d.get("proto"),
                     search=q[:200] if isinstance(q, str) and q.strip() else None,
                     app=d.get("app") if isinstance(d.get("app"), str) else None,
                     how=d.get("how") if isinstance(d.get("how"), str) else None,
                     file=d["file"][:200] if isinstance(d.get("file"), str) else None,
                     virus=d["virus"][:120] if isinstance(d.get("virus"), str) else None)
    except (ValueError, KeyError, TypeError):
        return None


def rotated_tail(path: str, budget: int) -> bytes:
    """The newest `budget` bytes of the log rotated out last (PATH.1, kept uncompressed for a day), from the start
    of a line; b"" when there is none. Read on start, so a restart soon after the nightly rotation still shows the
    last day rather than only the minutes since midnight."""
    if budget <= 0:
        return b""
    try:
        with open(path + ".1", "rb") as f:
            size = f.seek(0, os.SEEK_END)
            start = max(0, size - budget)
            f.seek(start)
            data = f.read(size - start)
    except OSError:
        return b""
    if start:
        cut = data.find(b"\n")
        data = data[cut + 1:] if cut >= 0 else b""
    if data and not data.endswith(b"\n"):
        data += b"\n"
    return data


class Tail:
    """Follows one log file across appends and rotation (new inode or shrunk file: start again)."""

    def __init__(self, path: str, kind: str, through: list | None = None, rotated: bool = False):
        """`through`: where lookups passing through (other sites, the don't-filter list) go; None: dropped,
        so reports, alerts and counts only see this site's own traffic. `rotated`: on the first read, also the
        newest part of the log rotated out last (see rotated_tail), within the same FIRST_READ."""
        self.path, self.kind, self.through = path, kind, through
        self.rotated = rotated
        self.inode = None
        self.pos = 0
        self.rest = b""

    def read_new(self, limit: int | None = None) -> list[Event]:
        try:
            st = os.stat(self.path)
        except OSError:
            return []
        if st.st_ino != self.inode or st.st_size < self.pos:
            first = self.inode is None
            self.inode, self.rest = st.st_ino, b""
            self.pos = max(0, st.st_size - FIRST_READ) if first else 0
            if first and self.rotated:
                self.rest = rotated_tail(self.path, FIRST_READ - st.st_size)
        if st.st_size == self.pos and not self.rest:
            return []
        with open(self.path, "rb") as f:
            f.seek(self.pos)
            data = f.read(st.st_size - self.pos if limit is None else min(limit, st.st_size - self.pos))
        self.pos += len(data)
        data = self.rest + data
        lines = data.split(b"\n")
        self.rest = lines.pop()  # incomplete last line
        out = []
        for raw in lines:
            if raw:
                e = parse_line(self.kind, raw.decode("utf-8", "replace"))
                if e and e.action == "through":
                    if self.through is not None:
                        self.through.append(e)
                elif e:
                    out.append(e)
        return out


class Store:
    def __init__(self, log_dir: str = LOG_DIR, max_events: int = MAX_EVENTS):
        self._new_through: list[Event] = []
        self.tails = [Tail(os.path.join(log_dir, "dns.jsonl"), "dns", self._new_through, rotated=True),
                      Tail(os.path.join(log_dir, "flows.jsonl"), "conn", rotated=True)]
        self.events: deque[Event] = deque(maxlen=max_events)
        self.through: deque[Event] = deque(maxlen=max_events // 4)  # passing through, kept apart
        self.lock = threading.Lock()
        self.last = 0.0

    def refresh(self) -> None:
        with self.lock:
            if time.monotonic() - self.last < 1:
                return
            self.last = time.monotonic()
            new = []
            for t in self.tails:
                new.extend(t.read_new())
            new.sort(key=lambda e: e.t)
            self.events.extend(new)
            self.through.extend(self._new_through)
            self._new_through.clear()

    def snapshot(self, through: bool = False) -> list[Event]:
        """This site's events (oldest first); with `through`, traffic passing through merged in."""
        self.refresh()
        with self.lock:
            if not through:
                return list(self.events)
            return sorted([*self.events, *self.through], key=lambda e: e.t)


STORE = Store()


def summary(events: list[Event], since: int, top: int = 8) -> dict:
    lookups = blocks = 0
    devices: set[str] = set()
    up = down = 0
    blocked_cat: Counter = Counter()
    blocked_site: Counter = Counter()
    by_device: Counter = Counter()
    data_site: Counter = Counter()
    data_device: Counter = Counter()
    recent_blocks: list[dict] = []
    for e in events:
        if e.t < since:
            continue
        devices.add(e.client)
        if e.kind == "dns":
            lookups += 1
            by_device[e.client] += 1
        if e.action in BLOCKED:
            blocks += 1
            blocked_cat[e.category or "other"] += 1
            blocked_site[e.site] += 1
            recent_blocks.append(e.as_dict())
        if e.kind == "end":
            up += e.bytes_up
            down += e.bytes_down
            data_site[e.site] += e.bytes_up + e.bytes_down
            data_device[e.client] += e.bytes_up + e.bytes_down
    return {
        "since": since,
        "lookups": lookups,
        "blocks": blocks,
        "devices": len(devices),
        "bytes_up": up,
        "bytes_down": down,
        "blocked_categories": blocked_cat.most_common(top),
        "blocked_sites": blocked_site.most_common(top),
        "busiest_devices": by_device.most_common(top),
        "data_sites": data_site.most_common(top),
        "data_devices": data_device.most_common(top),
        "recent_blocks": recent_blocks[-top:][::-1],
    }


def search(events: list[Event], since: int, client: str = "", site: str = "", action: str = "",
           kind: str = "", limit: int = 300, who: str = "", offset: int = 0, until: int = 0) -> list[dict]:
    """Newest first. Each event carries who was signed in at the device then (user, domain, dc, also: service
    accounts); `who` keeps the events of user names containing it (service accounts too). Pages: `offset` matches
    skipped, counted among the events up to `until` (when the first page was seen, so new events don't shift them)."""
    from . import users, vpnusers
    binds, service, dcs = users.snapshot()
    vpn = vpnusers.is_vpn
    who = who.lower()
    site = site.lower()
    out = []
    skip = offset
    for e in reversed(events):
        if e.t < since:
            break
        if until and e.t > until:
            continue
        if client and e.client != client:
            continue
        if site and site not in e.site:
            continue
        if action and e.action != action:
            continue
        if kind and e.kind != kind:
            continue
        w = users.who_at(e.client, e.t, binds, service, dcs) if binds or service or dcs or vpn(e.client) else {}
        if e.action == "through":  # another site or the don't-filter list: its label is in `group`
            w = {**w, "through": e.group}
        if who and who not in w.get("user", "").lower() and not any(who in a["user"].lower() for a in w.get("also", [])):
            continue
        if skip:
            skip -= 1
            continue
        out.append({**e.as_dict(), **w})
        if len(out) >= limit:
            break
    return out


@router.get("/summary")
def get_summary(hours: int = Query(24, ge=1, le=24 * 31), user: str = Depends(current_user)):
    return summary(STORE.snapshot(), int(time.time()) - hours * 3600)


@router.get("/events")
def get_events(hours: int = Query(24, ge=1, le=24 * 31), client: str = Query("", max_length=64),
               site: str = Query("", max_length=253), action: str = Query("", max_length=20),
               kind: str = Query("", max_length=8), limit: int = Query(300, ge=1, le=2000),
               who: str = Query("", max_length=128), through: bool = False,
               offset: int = Query(0, ge=0, le=1_000_000), until: int = Query(0, ge=0), user: str = Depends(current_user)):
    """`through`: also traffic passing through (other sites, the don't-filter list); action=through: only it.
    Older pages: `offset` (rows already shown) and `until` (the newest time on the first page)."""
    return search(STORE.snapshot(through or action == "through"), int(time.time()) - hours * 3600, client.strip(),
                  site.strip(), action, kind, limit, who.strip(), offset, until)
