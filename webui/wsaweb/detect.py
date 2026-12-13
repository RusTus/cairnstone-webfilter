"""Threat detection: signs of trouble in the traffic the filter already logs, for the wall screen and alerts.

Seven checks, each an alert the admin can turn up, down or off (Alerts page), none of them blocking anything:
- dns_tunnel: a device makes many long, random-looking lookups under one domain (data hidden in DNS);
- beacon: a device contacts a rarely used server at a regular interval for hours (malware checking in);
- lookalike: a site name imitating one of your own domains or the brands you list (or mixing alphabets);
- big_upload: a device sends a lot of data to one site in a day;
- first_vpn: a device uses a VPN, proxy, Tor or tunnel for the first time in 30 days;
- server_browse / iot_browse: a server or an IoT device (What it is, on Devices) looks up personal sites (social
  networks, games, dating, gambling, adult, illegal downloads, file hosting): someone is using it as a PC, or it is
  not doing what it should.

Settings: CONF (JSON) {"domains": [...], "ignore": [...], "upload_gb": 1}. The checks run over the last day of
events at most every few minutes (cached). Handled alerts stay quiet for a day.
"""
import json
import math
import os
import re
import tempfile
import threading
import time
from collections import Counter, defaultdict
from statistics import median

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import admin_user, any_user, audit

CONF = os.environ.get("WSA_DETECT_CONF", "/etc/wsa/detect.json")
WINDOW = 24 * 3600
EVERY = 300
DEFAULT_LEVELS = {"dns_tunnel": "serious", "beacon": "warning", "lookalike": "serious", "big_upload": "warning",
                  "first_vpn": "warning", "server_browse": "warning", "iot_browse": "info"}
# sites nobody should need from a server or a TV: a person is browsing on it, or it is not doing what it should
PERSONAL = {"social_networks", "games", "dating", "gambling", "adult", "warez", "filehosting"}

# lookups that are long and random on purpose: reputation and block-list services, reverse lookups
QUIET_DOMAINS = {"in-addr.arpa", "ip6.arpa", "local", "sophosxl.net", "spamhaus.org", "spamcop.net", "surbl.org",
                 "uribl.com", "dnswl.org", "mailspike.net", "abuseat.org", "sorbs.net", "senderscore.com",
                 "mcafee.com", "trendmicro.com", "e5.sk", "eset.com", "webroot.com", "brightcloud.com", "dnsbl.info",
                 "akadns.net", "akamaiedge.net", "cloudapp.net", "trafficmanager.net", "amazonaws.com",
                 "googleusercontent.com", "gvt1.com", "1e100.net", "apple.com", "icloud.com", "mozilla.net"}
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu", "ltd", "plc", "sch", "nhs", "police", "mod"}
TUNNEL_MIN = 150          # different long names under one domain from one device in a day
BEACON_MIN = 20           # connections
BEACON_SPAN = 6 * 3600    # over at least this long
BEACON_RARE = 2           # seen from at most this many devices

_lock = threading.Lock()
_cache: dict = {"at": 0, "key": None, "out": []}


# ---- settings ----
def load() -> dict:
    try:
        with open(CONF) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    clean = lambda xs: [x for x in xs if isinstance(x, str)] if isinstance(xs, list) else []  # noqa: E731
    gb = d.get("upload_gb", 1)
    return {"domains": clean(d.get("domains")), "ignore": clean(d.get("ignore")),
            "upload_gb": gb if isinstance(gb, (int, float)) and 0.1 <= gb <= 1000 else 1,
            "resolvers": [x for x in clean(d.get("resolvers")) if _ip(x)]}


def _ip(x: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False


_rs: dict = {"at": 0.0, "key": None, "set": frozenset()}


def resolver_set() -> frozenset:
    """The DNS servers that look up for others (Threat detection settings), re-read at most every 10 seconds."""
    now = time.monotonic()
    if now - _rs["at"] < 10:
        return _rs["set"]
    _rs["at"] = now
    try:
        key = os.stat(CONF).st_mtime_ns
    except OSError:
        key = None
    if key != _rs["key"]:
        _rs["key"], _rs["set"] = key, frozenset(load()["resolvers"])
    return _rs["set"]


# ---- helpers ----
def base_of(name: str) -> str:
    """The registered domain, roughly: example.com, example.co.uk."""
    parts = name.lower().rstrip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _entropy(s: str) -> float:
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values()) if s else 0.0


def _long_random(sub: str) -> bool:
    label = max(sub.split("."), key=len)
    return len(sub) >= 40 or (len(label) >= 24 and _entropy(label) >= 3.6)


def _under(name: str, domains) -> bool:
    name = name.lower().rstrip(".")
    return any(name == d or name.endswith("." + d) for d in domains)


# letters that look like others (lower case): Cyrillic and Greek look-alikes, and tricks in plain letters
CONFUSE = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
                         "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ο": "o", "α": "a", "ν": "v", "ρ": "p", "ε": "e",
                         "ι": "i", "κ": "k", "τ": "t", "υ": "u", "0": "o", "1": "l", "3": "e", "5": "s", "ı": "i"})
TRICKS = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("i", "l"))


def skeleton(s: str) -> str:
    s = s.lower().translate(CONFUSE)
    for a, b in TRICKS:
        s = s.replace(a, b)
    return s


def _edits(a: str, b: str, limit: int) -> int:
    """Damerau-Levenshtein distance, giving up past `limit`."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if prev2 is not None and i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def _decode(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return label.encode().decode("idna")
        except (UnicodeError, ValueError):
            return label
    return label


def _scripts(s: str) -> set[str]:
    out = set()
    for ch in s:
        o = ord(ch)
        if ch.isascii():
            if ch.isalpha():
                out.add("latin")
        elif 0x400 <= o <= 0x4ff:
            out.add("cyrillic")
        elif 0x370 <= o <= 0x3ff:
            out.add("greek")
        elif ch.isalpha():
            out.add("other")
    return out


def lookalike(name: str, own: list[str]) -> str | None:
    """Why this name looks like one of `own` (registered domains like example.com), else None."""
    base = base_of(name)
    if not base or _under(name, own):
        return None
    label = _decode(base.split(".")[0])
    sc = _scripts(label)
    if "latin" in sc and ({"cyrillic", "greek"} & sc):
        return "mixes alphabets"
    for o in own:
        ol = o.split(".")[0]
        if len(ol) < 4:
            continue
        if label == ol:
            return f"same name as {o}, other ending"
        sk, osk = skeleton(label), skeleton(ol)
        if sk == osk:
            return f"looks like {o}"
        limit = 1 if len(ol) < 9 else 2
        if len(ol) >= 5 and _edits(label, ol, limit) <= limit:
            return f"one or two letters from {o}"
        if len(ol) >= 5 and re.search(r"(^|-)" + re.escape(ol) + r"(-|$)", label):
            return f"uses {o}'s name with other words"
    return None


# ---- the checks ----
def detections(events, now: int, protected_names, vpn_apps: dict, first_seen, settings: dict,
               role_of=lambda ip: None, subject_of=lambda ip, t: ip) -> list[dict]:
    """Alerts (wall.alerts groups) from the last day of events. `protected_names(name)` -> True for protected apps'
    site names; `vpn_apps` {id: name}; `first_seen(client, app)` -> first hour seen before today, or None;
    `role_of(ip)` -> "server", "iot" or None (What it is); `subject_of(ip, t)` -> what a first use is judged for
    (vpnusers.subject: "vpn:<user>" on a VPN tunnel address, else the address)."""
    since = now - WINDOW
    ignore = set(settings["ignore"])
    own = [d.lower() for d in settings["domains"]]
    out: list[dict] = []

    def quiet(name: str) -> bool:
        return _under(name, QUIET_DOMAINS) or _under(name, ignore) or protected_names(name)

    tunnel: dict = defaultdict(set)
    looks: dict = {}
    conns: dict = defaultdict(list)
    site_devices: dict = defaultdict(set)
    upload: Counter = Counter()
    upload_night: Counter = Counter()
    vpn: dict = {}
    browse: dict = {}
    roles: dict = {}
    vias: dict = {}   # alert key -> {"via", "match", "gap"}: lookups through a resolver (via.py)

    def note(key, e):
        if getattr(e, "via", None):
            from .wall import note_via
            note_via(vias.setdefault(key, {}), e)

    last_ip: dict = {}   # subject -> (time, address): a VPN user's newest tunnel address

    for e in events:
        if e.t < since or not e.site:
            continue
        c = subject_of(e.client, e.t)   # the address, or "vpn:<user>" on a VPN tunnel address
        if c != e.client and e.t >= last_ip.get(c, (0,))[0]:
            last_ip[c] = (e.t, e.client)
        if e.kind == "dns" and e.category in PERSONAL and getattr(e, "match", None) != "unknown":
            # (a resolver's own lookups for others, nobody matched, are not the resolver browsing)
            if e.client not in roles:
                roles[e.client] = role_of(e.client)
            if roles[e.client]:
                b = browse.setdefault(e.client, {"role": roles[e.client], "sites": Counter(), "cats": Counter(),
                                                 "first": e.t, "last": e.t, "blocked": 0})
                b["sites"][base_of(e.site)] += 1
                note(("browse", e.client), e)
                b["cats"][e.category] += 1
                b["first"], b["last"] = min(b["first"], e.t), max(b["last"], e.t)
                b["blocked"] += e.action in ("block", "warn", "audit")
        if e.kind == "dns":
            base = base_of(e.site)
            sub = e.site.lower().rstrip(".")[:-len(base)].rstrip(".")
            if sub and _long_random(sub) and not quiet(e.site):
                tunnel[(c, base)].add(sub)
                note(("dns_tunnel", c, base), e)
            if own or e.site.startswith("xn--") or ".xn--" in e.site:
                k = (c, base)
                if k not in looks:
                    why = lookalike(e.site, own)
                    looks[k] = (why, e.site, e.t) if why and not quiet(e.site) else None
                if looks[k]:
                    note(("lookalike",) + k, e)
        elif e.kind == "conn" and e.action in ("allow", "audit"):
            site = e.site
            conns[(c, site)].append(e.t)
            site_devices[site].add(c)
        elif e.kind == "end":
            upload[(c, e.site)] += e.bytes_up
            if time.localtime(e.t).tm_hour in (22, 23, 0, 1, 2, 3, 4, 5):
                upload_night[(c, e.site)] += e.bytes_up
        if e.app in vpn_apps and e.kind in ("dns", "conn"):
            v = vpn.setdefault((c, e.app), [e.t, e.t, 0, e.action])
            v[0], v[1], v[2] = min(v[0], e.t), max(v[1], e.t), v[2] + 1
            note(("first_vpn", c, e.app), e)

    for (client, base), subs in tunnel.items():
        if len(subs) >= TUNNEL_MIN:
            out.append({"id": f"dns_tunnel|{client}|{base}", "kind": "dns_tunnel", "device": client, "site": base,
                        "count": len(subs), "example": sorted(subs, key=len)[-1][:80] + "." + base,
                        "first": since, "last": now})
    for (client, site), ts in conns.items():
        if len(ts) < BEACON_MIN or len(site_devices[site]) > BEACON_RARE or quiet(site):
            continue
        ts.sort()
        if ts[-1] - ts[0] < BEACON_SPAN:
            continue
        gaps = [b - a for a, b in zip(ts, ts[1:]) if b > a]
        if not gaps:
            continue
        m = median(gaps)
        if not 60 <= m <= 7200:
            continue
        steady = sum(1 for g in gaps if abs(g - m) <= max(10, m * 0.15)) / len(gaps)
        if steady >= 0.8:
            out.append({"id": f"beacon|{client}|{site}", "kind": "beacon", "device": client, "site": site,
                        "count": len(ts), "every": int(m), "hours": round((ts[-1] - ts[0]) / 3600, 1),
                        "first": ts[0], "last": ts[-1]})
    for (client, base), v in looks.items():
        if v:
            why, name, t = v
            out.append({"id": f"lookalike|{client}|{base}", "kind": "lookalike", "device": client, "site": name,
                        "why": why, "count": 1, "first": t, "last": t})
    limit = settings["upload_gb"] * 1e9
    for (client, site), n in upload.items():
        if n >= limit and not quiet(site):
            out.append({"id": f"big_upload|{client}|{site}", "kind": "big_upload", "device": client, "site": site,
                        "bytes": n, "night": upload_night[(client, site)] >= n / 2, "count": 1, "first": since,
                        "last": now})
    for (client, app), (first, last, n, action) in vpn.items():
        if first_seen(client, app, first) is None:
            out.append({"id": f"first_vpn|{client}|{app}", "kind": "first_vpn", "device": client, "app": app,
                        "app_name": vpn_apps[app], "site": vpn_apps[app], "count": n, "first": first, "last": last,
                        "blocked": action in ("block", "warn"), "audit": action == "audit"})
    for client, b in browse.items():
        kind = "server_browse" if b["role"] == "server" else "iot_browse"
        out.append({"id": f"{kind}|{client}", "kind": kind, "device": client, "role": b["role"],
                    "site": b["sites"].most_common(1)[0][0], "sites": [x for x, _ in b["sites"].most_common(5)],
                    "category": b["cats"].most_common(1)[0][0], "count": sum(b["sites"].values()),
                    "blocked": b["blocked"], "first": b["first"], "last": b["last"]})
    for a in out:   # a VPN user (keyed "vpn:<user>"): shown on their newest tunnel address
        d = a["device"]
        if d.startswith("vpn:"):
            a["vpn_user"], a["device"] = d[4:], last_ip.get(d, (0, d))[1]
    for a in out:   # which resolver the lookups came through, and how surely they are this device's
        kind, rest = a["id"].split("|", 1)
        v = vias.get(("browse", rest) if kind in ("server_browse", "iot_browse") else (kind, *rest.split("|", 1)))
        if v:
            a.update(v)
    return out


def _roles():
    """role_of(ip) -> "server" (on the Users page's Servers list), "iot" (marked as IoT) or None."""
    from . import devices, users
    ident = devices.Ident()
    iot = devices.iot_ips(ident)
    srv = users.server_matcher()

    def f(ip: str):
        return "iot" if ip in iot else "server" if srv(ip) else None
    return f


def _first_seen_db():
    """first_seen(client, app, before) from the long-term history: was the app used by the device in the 30 days
    before `before`?"""
    from . import history

    from . import vpnusers

    def f(client: str, app: str, before: int):
        lo, hi = before - 30 * 86400, before - before % 3600
        with history._LOCK:
            db = history.connect()
            try:
                if client.startswith("vpn:"):   # a VPN user: the hours any tunnel address they had used the app
                    rows = db.execute("SELECT client, hour FROM apps_seen WHERE app = ? AND hour >= ? AND hour < ? "
                                      "ORDER BY hour", (app, lo, hi)).fetchall()
                else:
                    r = db.execute("SELECT MIN(hour) FROM apps_seen WHERE client = ? AND app = ? AND hour >= ? "
                                   "AND hour < ?", (client, app, lo, hi)).fetchone()
                    rows = None
            finally:
                db.close()
        if rows is None:
            return r[0] if r else None
        who = client[4:]
        for ip, hour in rows:
            if vpnusers.is_vpn(ip) and who in vpnusers.users_in(ip, hour, hour + 3600):
                return hour
        return None
    return f


def wall_groups(events, now: int, levels: dict, handled: dict) -> list[dict]:
    """The detection alerts for the wall feed (cached a few minutes), with their levels; quiet a day once handled."""
    with _lock:
        stamp = os.stat(CONF).st_mtime_ns if os.path.exists(CONF) else 0
        if now - _cache["at"] >= EVERY or _cache["key"] != stamp or now < _cache["at"]:
            from . import apps
            a = apps.load()["apps"]
            prot = [n for x in a if x["protected"] for n in x["names"]]
            vpn_apps = {x["id"]: x["name"] for x in a if x["kind"] == "vpn_proxy"}
            try:
                from . import vpnusers
                _cache["out"] = detections(events, now, lambda n: _under(n, prot), vpn_apps,
                                           _first_seen_db(), load(), _roles(), vpnusers.subject)
            except Exception as e:  # a detection must never take the wall screen down
                print(f"wsa-web: detection failed: {e!r}", flush=True)
                _cache["out"] = []
            _cache["at"], _cache["key"] = now, stamp
        found = _cache["out"]
    out = []
    for g in found:
        level = levels.get(g["kind"], DEFAULT_LEVELS[g["kind"]])
        if level == "off" or (g["id"] in handled and now - int(handled[g["id"]]) < WINDOW):
            continue
        out.append({**g, "level": level})
    return out


def reset_cache() -> None:
    with _lock:
        _cache["at"] = 0


# ---- API ----
router = APIRouter(prefix="/api/detect")


@router.get("/settings")
def get_settings(user: str = Depends(any_user)):
    d = load()
    try:
        from . import users, via
        from .activity import STORE
        from .connection import _resolvers
        with users._LOCK:
            dcs = users._dc_addrs(users._load())
        d["suggest"] = via.suggest(STORE.snapshot(), set(d["resolvers"]), dcs, _resolvers())
    except Exception as e:   # noqa: BLE001 - the settings still show
        print(f"wsa-web: resolver suggestions: {e!r}", flush=True)
        d["suggest"] = []
    return d


class SettingsIn(BaseModel):
    domains: list[str] = Field(default_factory=list, max_length=200)
    ignore: list[str] = Field(default_factory=list, max_length=1000)
    upload_gb: float = Field(1, ge=0.1, le=1000)
    resolvers: list[str] | None = Field(None, max_length=50)


HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def _hosts(xs: list[str], what: str) -> list[str]:
    out = []
    for x in xs:
        x = re.sub(r"^[a-z][a-z0-9+.-]*://", "", x.strip().lower()).split("/")[0].split(":")[0].rstrip(".")
        if not x:
            continue
        if x.startswith("*."):
            x = x[2:]
        if not HOST.match(x):
            raise HTTPException(422, f"{what}: {x[:80]!r} is not a site name (example: example.com).")
        out.append(x)
    return list(dict.fromkeys(out))


@router.put("/settings")
def put_settings(body: SettingsIn, user: str = Depends(admin_user)):
    before = load()
    rs = before["resolvers"] if body.resolvers is None else []
    for x in body.resolvers or ():
        x = x.strip()
        if not _ip(x):
            raise HTTPException(422, f"DNS servers that look up for others: {x[:60]!r} is not an address (example: 192.0.2.10).")
        if x not in rs:
            rs.append(x)
    d = {"domains": _hosts(body.domains, "Your domains"), "ignore": _hosts(body.ignore, "Ignore"),
         "upload_gb": body.upload_gb, "resolvers": rs}
    os.makedirs(os.path.dirname(CONF) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CONF) or ".", prefix=".detect-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1)
    os.chmod(tmp, 0o640)
    os.replace(tmp, CONF)
    changed = sorted(k for k in d if before.get(k) != d[k])
    if changed:
        audit(user, "settings", what="threat-detection", changed=changed)
    reset_cache()
    _rs["at"] = 0
    from . import via
    via.reset()
    return get_settings(user)
