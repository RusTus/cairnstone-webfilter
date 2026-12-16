"""Wall screen: a read-only "needs attention now" view for a NOC screen or kiosk, at /wall.

The admin chooses who can open it: nobody (off, the default), anyone who has the link with its key, or
anyone who can reach the web interface. It never signs anyone in and never changes anything; the key only
opens this one read-only view. Admins can always see it, and mark alerts as handled from the web UI.
"""
import json
import os
import re
import secrets
import tempfile
import threading
import time
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from . import elkdns, policy, status, vpnusers
from .activity import BLOCKED, STORE, Event
from .auth import STATE_DIR, admin_user, current_user, session_user
from .devices import Ident, site_of

SETTINGS_FILE = os.path.join(STATE_DIR, "wall.json")
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
WINDOW = 24 * 3600
MODES = ("off", "key", "open")
SECURITY = {"malware", "phishing", "cryptojacking", "threats", "newly_registered"}
LEVELS = {"critical": 0, "serious": 1, "warning": 2, "info": 3}
# which blocked categories raise an alert, and how loud; the admin can change these ("off": no alert)
DEFAULT_LEVELS = {"malware": "critical", "phishing": "critical", "cryptojacking": "critical", "threats": "critical",
                  "newly_registered": "warning",
                  "adult": "serious", "vpn": "warning", "new_device": "info", "ids": "critical",
                  "request": "warning", "search_self_harm": "critical", "search_violence": "serious",
                  "search_extremism": "serious", "search_drugs": "warning", "search_own": "warning",
                  "remote_tool": "serious", "dns_tunnel": "serious", "beacon": "warning", "lookalike": "serious",
                  "big_upload": "warning", "first_vpn": "warning", "download": "warning",
                  "server_browse": "warning", "iot_browse": "info",
                  "virus": "critical"}
CAT_RE = re.compile(r"^[a-z0-9_-]{1,40}$")
LIST_STALE = 3 * 86400
KEEP_HOURS = (1, 2, 4, 8, 12, 24)
STOPPED = ("block", "warn", "audit")  # what a group did when its rule warns about or blocks (audit: would have)  # how long an alert stays up after it was last seen (the admin's choice)

router = APIRouter(prefix="/api/wall")
_LOCK = threading.Lock()


# ---- settings: {mode, key, handled: {alert id: time}, handled_all: time} ----
def load() -> dict:
    try:
        with open(SETTINGS_FILE) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    if d.get("mode") not in MODES:
        d["mode"] = "off"
    if not isinstance(d.get("key"), str) or len(d["key"]) < 20:
        d["key"] = secrets.token_urlsafe(24)
    if not isinstance(d.get("handled"), dict):
        d["handled"] = {}
    d["handled_all"] = int(d.get("handled_all") or 0)
    if d.get("keep_hours") not in KEEP_HOURS:
        d["keep_hours"] = 24
    lv = d.get("levels") if isinstance(d.get("levels"), dict) else {}
    d["levels"] = {**DEFAULT_LEVELS, **{k: v for k, v in lv.items() if isinstance(k, str) and CAT_RE.match(k)
                                        and (v in LEVELS or v == "off")}}
    # remote-control programs the organisation uses for IT support: no remote-control alert while allowed
    it = d.get("it_tools")
    d["it_tools"] = sorted({x for x in it if isinstance(x, str) and CAT_RE.match(x)}) if isinstance(it, list) else []
    return d


def save(d: dict) -> None:
    cutoff = time.time() - 2 * WINDOW  # handled marks older than the alert window no longer matter
    d["handled"] = {k: t for k, t in d["handled"].items() if t > cutoff}
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".wall-")
    with os.fdopen(fd, "w") as f:  # 0600: the key is in here
        json.dump(d, f, indent=1)
    os.replace(tmp, SETTINGS_FILE)


def _audit(user: str, what: str, **extra) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "what": what, **extra}) + "\n")
    except OSError:
        pass


# ---- alerts ----
def event_kind(e: Event, levels: dict) -> tuple[str, str] | None:
    """(kind, level) for events an admin should see right away, else None."""
    if e.action not in BLOCKED and e.action not in ("continue", "monitor"):  # continue: past a warning page
        return None
    dl = (e.category or "").startswith("dl:")
    level = levels.get("download" if dl else e.category or "", "off")
    if level == "off":
        return None
    if dl:
        return "download", level
    if e.category == "virus":
        return "virus", level
    kind = ("security" if e.category in SECURITY else "adult" if e.category == "adult"
            else "bypass" if e.category in ("vpn", "doh") else "blocked")
    return kind, level


VIA_RANK = {"direct": 0, "name": 1, "ip": 2, "unknown": 3}


def note_via(a: dict, e) -> None:
    """An alert made of lookups through a DNS server that looks up for others (via.py): which resolver, the surest
    match seen (name, then ip, then unknown: the PC is not known) and its smallest gap in seconds."""
    if not getattr(e, "via", None):
        return
    a["via"] = e.via
    m, gap = e.match or "unknown", abs(int(e.gap or 0))
    old = a.get("match")
    if old is None or VIA_RANK[m] < VIA_RANK[old] or (m == old and gap < a.get("gap", gap)):
        a["match"], a["gap"] = m, gap


def _vpn_mark(a: dict, e, subj: str) -> None:
    """A VPN user's alert (keyed by the person, vpnusers.subject): shown on their newest tunnel address."""
    if subj != e.client:
        a["vpn_user"] = subj[4:]
        if e.t >= a["last"]:
            a["device"] = e.client


def alerts(events: list[Event], now: int, ident: Ident, handled: dict, handled_all: int,
           box: dict | None = None, levels: dict | None = None, extra: list[dict] | None = None,
           it_tools: set | frozenset = frozenset()) -> list[dict]:
    levels = DEFAULT_LEVELS if levels is None else levels
    since = now - WINDOW
    groups: dict[str, dict] = {}
    for e in events:
        if e.t < since:
            continue
        k = event_kind(e, levels)
        if not k:
            continue
        site = site_of(e.site)
        subj = vpnusers.subject(e.client, e.t)
        aid = f"{k[0]}|{subj}|{site}"
        a = groups.get(aid)
        if not a:
            a = groups[aid] = {"id": aid, "kind": k[0], "level": k[1], "device": e.client, "site": site,
                               "hosts": Counter(), "category": e.category, "count": 0, "first": e.t, "last": e.t}
        _vpn_mark(a, e, subj)
        a["count"] += 1
        note_via(a, e)
        if e.action == "audit":
            a["audit"] = True  # would have been blocked (enforcement off)
        elif e.action == "warn":
            a["warned"] = True  # warning page shown
        elif e.action == "monitor":
            a["monitored"] = True  # a category set to Monitor: let through, watched
        elif e.action == "continue":
            a["continued"] = True  # and the person chose to continue
        a["last"] = max(a["last"], e.t)
        a["hosts"][e.site] += 1
        if e.file and e.file not in a.setdefault("files", []) and len(a["files"]) < 5:
            a["files"].append(e.file)
        if e.virus and e.virus not in a.setdefault("viruses", []) and len(a["viruses"]) < 5:
            a["viruses"].append(e.virus)
    # worrying searches (inspected HTTPS): one alert per device and topic, with the latest words
    from . import searches
    for e in searches.merged(events, since):
        if e.t < since or not e.search:
            continue
        topic = searches.concern(e.search)
        level = levels.get(f"search_{topic}", "off") if topic else "off"
        if level == "off":
            continue
        subj = vpnusers.subject(e.client, e.t)
        aid = f"search|{subj}|{topic}"
        a = groups.get(aid)
        if not a:
            a = groups[aid] = {"id": aid, "kind": "search", "level": level, "device": e.client, "site": e.site,
                               "topic": topic, "topic_label": searches.label(topic), "terms": [], "count": 0,
                               "first": e.t, "last": e.t}
        _vpn_mark(a, e, subj)
        a["count"] += 1
        a["last"] = max(a["last"], e.t)
        a["site"] = e.site
        if e.search not in a["terms"]:
            a["terms"] = ([e.search] + a["terms"])[:3]
    # remote-control and tunnel programs often used by scammers and attackers (AnyDesk, ScreenConnect...):
    # one alert per device and app, allowed or not; once marked handled it stays quiet for a day (these
    # programs keep talking to their servers all the time they run). The organisation's own IT tools (ticked in
    # Policy > Remote access) stay quiet while allowed; a group that warns about or blocks one still raises it.
    remote_level = levels.get("remote_tool", "serious")
    if remote_level != "off":
        from . import apps
        risky = apps.abused()
        for e in events:
            if e.t < since or not e.app or e.app not in risky:
                continue
            if e.app in it_tools and e.action not in STOPPED:
                continue
            subj = vpnusers.subject(e.client, e.t)
            aid = f"remote|{subj}|{e.app}"
            if aid in handled and now - int(handled[aid]) < WINDOW:
                continue
            a = groups.get(aid)
            if not a:
                a = groups[aid] = {"id": aid, "kind": "remote", "level": remote_level, "device": e.client,
                                   "site": e.site, "app": e.app, "app_name": risky[e.app], "hows": [], "count": 0,
                                   "first": e.t, "last": e.t, "actions": []}
            _vpn_mark(a, e, subj)
            a["count"] += 1
            note_via(a, e)
            if e.t >= a["last"] and e.site:
                a["site"] = e.site
            a["first"], a["last"] = min(a["first"], e.t), max(a["last"], e.t)
            if e.how and e.how not in a["hows"]:
                a["hows"].append(e.how)
            if e.action not in a["actions"]:
                a["actions"].append(e.action)
            if e.action in ("block", "warn"):
                a["blocked"] = True
            elif e.action == "audit":
                a["audit"] = True
    # new devices: first heard by the device detector in the last day
    new_level = levels.get("new_device", "info")
    try:
        from . import quarantine
        waiting = set(quarantine.held(ident).values()) if new_level != "off" and hasattr(ident, "mac_of") else set()
    except Exception:   # noqa: BLE001 - the alert still shows
        waiting = set()
    for mac, rec in ident.sense.items() if new_level != "off" else ():
        first = int(rec.get("first") or 0)
        if first < since:
            continue
        ips = sorted((rec.get("ips") or {}).items(), key=lambda x: -x[1])
        ip = ips[0][0] if ips else None
        aid = f"new|{mac}"
        groups[aid] = {"id": aid, "kind": "new_device", "level": new_level, "device": ip, "mac": mac,
                       "maker": rec.get("maker"), "what": " · ".join(x for x in (rec.get("kind"), rec.get("os")) if x),
                       "count": 1, "first": first, "last": first, "waiting": mac in waiting}
    for a in extra or ():   # already grouped elsewhere (intrusion detection)
        groups[a["id"]] = a
    out = []
    for a in groups.values():
        was = max(handled_all, int(handled.get(a["id"], 0)))
        if a["last"] <= was:
            continue     # (a new hit after Handled brings the row back)
        if was and a.get("others"):   # reopened: which outside addresses are new since it was marked handled
            for x in a["others"]:
                x["new"] = x["first"] > was
            a["others_new"] = sum(1 for x in a["others"] if x["new"])
        if "hosts" in a:
            a["hosts"] = [h for h, _ in a["hosts"].most_common(3)]
        if a.get("via"):
            a["via_name"] = ident.admin_name(a["via"]) or ident.auto_name(a["via"])
            w = elkdns.wanted(a)
            res = elkdns.cached(w[0], w[1], a["last"]) if w else None
            if res and elkdns.apply(a, res, ident):   # the PC that asked, from the DCs' DNS log (known already: never waits)
                out.append(a)
                continue
        if a.get("device") and vpnusers.is_vpn(a["device"]):   # a VPN tunnel address: whoever had it then
            a["vpn_user"] = a.get("vpn_user") or vpnusers.user_at(a["device"], a["last"])
            a["name"] = f"VPN: {a['vpn_user']}" if a["vpn_user"] else "VPN user"
            a["user"] = None
        elif a.get("device"):
            a["name"] = ident.admin_name(a["device"]) or ident.auto_name(a["device"])
            who = getattr(ident, "user", None)
            a["user"] = who(a["device"]) if who else None
        out.append(a)
    out.extend(box_alerts(box or {}, now))
    out.sort(key=lambda a: (LEVELS[a["level"]], -a["last"]))
    return out[:60]


def box_alerts(box: dict, now: int) -> list[dict]:
    """Problems with the box itself: these stay up until fixed (they cannot be marked as handled)."""
    out = []
    names = {"wsa-dns": "Filter", "wsa-blockpage": "Block page", "wsa-guard": "Fail-open guard",
             "wsa-web": "Web UI", "wsa-sense": "Device detector",
             "wsa-identify": "Device identification"}
    for svc, st in (box.get("services") or {}).items():
        if st != "active":
            out.append({"id": "svc|" + svc, "kind": "service", "level": "critical", "service": names.get(svc, svc),
                        "state": st, "last": now, "box": True})
    guard = box.get("guard") or {}
    if guard.get("mode") == "bypass":
        out.append({"id": "bypass", "kind": "unfiltered", "level": "critical", "reason": guard.get("reason"),
                    "last": now, "box": True})
    sw = box.get("switches") or {}
    if sw.get("hour", 0) >= sw.get("flap_hour", 3):
        last = next((e for e in sw.get("recent") or [] if e.get("mode") == "bypass"), {})
        out.append({"id": "flapping", "kind": "flapping", "level": "serious", "count": sw["hour"], "day": sw.get("day"),
                    "reason": last.get("reason"), "hold": last.get("hold") or 0, "last": now, "box": True})
    if box.get("mode") == "audit":
        out.append({"id": "audit", "kind": "audit", "level": "info", "last": now, "box": True})
    mem = box.get("memory")
    if mem:
        avail, total = mem["available_mb"], mem["total_mb"]
        level = "critical" if avail < max(100, total * 0.05) else "serious" if avail < max(250, total * 0.10) else None
        if level:
            out.append({"id": "memory", "kind": "memory", "level": level, "available_mb": avail, "total_mb": total,
                        "last": now, "box": True})
    fd = box.get("files")
    if fd and fd["open"] * 100 >= fd["limit"] * status.FILES_HIGH:
        out.append({"id": "files", "kind": "files", "level": "serious", "open": fd["open"], "limit": fd["limit"],
                    "sockets": fd.get("sockets", 0), "last": now, "box": True})
    lists = box.get("lists") or []
    stale = [x["category"] for x in lists if now - x["updated"] > LIST_STALE]
    if stale:
        out.append({"id": "lists", "kind": "lists_old", "level": "warning", "categories": stale,
                    "updated": min(x["updated"] for x in lists if x["category"] in stale), "last": now, "box": True})
    return out


def stats(events: list[Event], now: int) -> dict:
    since = now - WINDOW
    hours = [[0, 0] for _ in range(24)]
    lookups = blocks = up_down = 0
    devices, online = set(), set()
    cats: Counter = Counter()
    recent: list[dict] = []
    for e in events:
        if e.t < since:
            continue
        devices.add(e.client)
        if e.t >= now - 900:
            online.add(e.client)
        h = min(23, (e.t - since) // 3600)
        if e.kind == "dns":
            lookups += 1
            hours[h][0] += 1
        if e.action in BLOCKED:
            blocks += 1
            hours[h][1] += 1
            cats[e.category or "other"] += 1
            recent.append(e)
        if e.kind == "end":
            up_down += e.bytes_up + e.bytes_down
    return {"lookups": lookups, "blocks": blocks, "data": up_down, "devices": len(devices),
            "online": len(online), "hours": hours, "hours_start": since,
            "categories": cats.most_common(6),
            "recent": [{"t": e.t, "device": e.client, "site": e.site, "category": e.category}
                       for e in recent[-8:][::-1]]}


_day = {"at": 0.0, "data": None}
_day_lock = threading.Lock()


def history_day(now: int, ttl: float = 60) -> dict | None:
    """The last 24 hours' lookups, blocks (warnings included), hourly bars and top blocked categories from stored
    history (history.py, every lookup ever logged; kept on disk): right after a restart and on busy networks, where
    the events in memory hold only part of the day. None when there is no history yet (the counts in memory are
    used). Cached for a minute (the history is written once a minute)."""
    with _day_lock:
        if _day["data"] is not None and time.time() - _day["at"] < ttl:
            return _day["data"]
        from . import history
        since = now - WINDOW
        try:
            db = history.connect()
            try:
                rows = db.execute("SELECT hour, SUM(lookups), SUM(blocks + warns) FROM hourly WHERE hour >= ? "
                                  "GROUP BY hour", (since - 1800,)).fetchall()
                cats = db.execute("SELECT category, SUM(blocks + warns) AS b FROM hourly WHERE hour >= ? AND "
                                  "category != '' GROUP BY category HAVING b > 0 ORDER BY b DESC LIMIT 6",
                                  (since - 1800,)).fetchall()
            finally:
                db.close()
        except Exception:   # noqa: BLE001 - no history: the counts in memory
            rows, cats = [], []
        data = None
        if rows:
            hours = [[0, 0] for _ in range(24)]
            for hour, n, b in rows:   # each stored hour in the bar its middle falls in
                h = max(0, min(23, (hour + 1800 - since) // 3600))
                hours[h][0] += n or 0
                hours[h][1] += b or 0
            data = {"lookups": sum(r[1] or 0 for r in rows), "blocks": sum(r[2] or 0 for r in rows), "hours": hours,
                    "categories": [[c, b] for c, b in cats]}
        _day.update(at=time.time(), data=data)
        return data


def recent_blocks(mine: list[Event], now: int, ident=None, n: int = 8) -> list[dict]:
    """The newest blocks, each on the device that asked: lookups through a DC credited to the PC (via.py), or named
    from the DCs' DNS log when that answer is known already (never waits). One row per lookup."""
    since = now - WINDOW
    out: list[dict] = []
    seen = set()
    for e in reversed(mine):
        if e.t < since:
            break
        if e.action not in BLOCKED:
            continue
        k = (e.t, e.site, getattr(e, "via", None) or e.client)
        if k in seen:
            continue    # (one lookup credited to several PCs: the surest one, listed first)
        seen.add(k)
        r = {"t": e.t, "device": e.client, "site": e.site, "category": e.category}
        if getattr(e, "via", None):
            r["via"], r["match"] = e.via, e.match or "unknown"
            a = {"via": e.via, "match": r["match"], "site": e.site}
            w = elkdns.wanted(a)
            res = elkdns.cached(w[0], w[1], e.t) if w else None
            if res and elkdns.apply(a, res, ident):
                r["device"], r["match"] = a["device"], "dnslog"
                if a.get("relay"):
                    r["relay"] = a["relay"]
        out.append(r)
        if len(out) >= n:
            break
    return out


def feed(now: int | None = None, box: dict | None = None) -> dict:
    now = now or int(time.time())
    events = STORE.snapshot()
    ident = Ident()
    with _LOCK:
        d = load()
    if box is None:
        box = {"services": status.services(), "guard": status._kv(status.GUARD_STATE), "lists": status.lists(),
               "bridge": status.bridge(), "mode": policy.mode(), "memory": status.memory(),
               "switches": status.switches(now), "files": status.files(now)}
    from . import ids
    from . import requests
    from . import detect
    from . import via
    mine = via.credited(events)   # lookups through a domain controller credited to the PC that asked
    extra = (ids.wall_groups(now - WINDOW, d["levels"].get("ids", "critical")) + requests.wall_groups(d["levels"])
             + detect.wall_groups(mine, now, d["levels"], d["handled"]))
    al = alerts(mine, now, ident, d["handled"], d["handled_all"], box, d["levels"], extra, set(d["it_tools"]))
    from . import scan, health
    # an alert not seen again for the chosen hours goes by itself (problems with the box stay until fixed)
    keep = d["keep_hours"] * 3600
    al = [a for a in al if a.get("box") or now - int(a.get("last") or now) <= keep]
    from . import agentident, certreject
    al = sorted(al + ids.box_alert(now) + scan.box_alert(now) + health.box_alert(now) + certreject.box_alert(now)
                + agentident.box_alert(now), key=lambda a: (LEVELS[a["level"]], -a["last"]))[:60]
    s = stats(events, now)
    if day := history_day(now):   # the whole day from stored history (the events in memory may hold only part)
        s.update(day)
    s["recent"] = recent_blocks(mine, now, ident)
    names = {}
    for r in s["recent"]:
        names[r["device"]] = ident.admin_name(r["device"]) or ident.auto_name(r["device"])
        if r.get("via"):
            names[r["via"]] = ident.admin_name(r["via"]) or ident.auto_name(r["via"])
    level = min((LEVELS[a["level"]] for a in al), default=9)
    return {"time": now, "alerts": al, "stats": s, "names": {k: v for k, v in names.items() if v}, "keep_hours": d["keep_hours"],
            "state": "critical" if level <= 1 else "warning" if level == 2 else "ok",
            "filtering": (box.get("guard") or {}).get("mode", "unknown"), "mode": box.get("mode", "block"),
            "services_ok": all(v == "active" for v in (box.get("services") or {}).values())}


def _allowed(request: Request, d: dict) -> bool:
    if session_user(request):
        return True
    if d["mode"] == "open":
        return True
    if d["mode"] == "key":
        given = request.headers.get("x-wall-key", "")
        return bool(given) and secrets.compare_digest(given.encode(), d["key"].encode())
    return False


@router.get("/feed")
def get_feed(request: Request):
    with _LOCK:
        d = load()
    if not _allowed(request, d):
        if d["mode"] == "off":
            raise HTTPException(403, "off")
        raise HTTPException(403, "key")
    f = feed()
    if not session_user(request):
        # the wall screen may be on show: what someone searched for stays with the signed-in staff
        for a in f["alerts"]:
            a.pop("terms", None)
    return f


class Settings(BaseModel):
    mode: str


def _out(d: dict) -> dict:
    cats = [x["category"] for x in status.lists()]
    known = list(dict.fromkeys([*DEFAULT_LEVELS, *cats, "deny-list"]))
    from . import apps
    risky = apps.abused()
    return {"mode": d["mode"], "key": d["key"], "keep_hours": d["keep_hours"], "keep_choices": list(KEEP_HOURS),
            "levels": {c: d["levels"].get(c, "off") for c in known}, "it_tools": d["it_tools"],
            "it_tool_names": [risky.get(x, x) for x in d["it_tools"]]}


@router.get("/settings")
def get_settings(user: str = Depends(admin_user)):
    with _LOCK:
        d = load()
        if not os.path.exists(SETTINGS_FILE):
            save(d)  # keep the key that is shown
    return _out(d)


class Levels(BaseModel):
    levels: dict[str, str]


@router.put("/levels")
def put_levels(body: Levels, user: str = Depends(current_user)):
    for c, v in body.levels.items():
        if not CAT_RE.match(c) or not (v in LEVELS or v == "off"):
            raise HTTPException(422, f"Unknown setting for {c[:40]!r}.")
    with _LOCK:
        d = load()
        changes = {c: [d["levels"].get(c, "off"), v] for c, v in body.levels.items() if d["levels"].get(c, "off") != v}
        d["levels"].update(body.levels)
        save(d)
    if changes:
        _audit(user, "alert-levels", changes=changes)
    return _out(d)


@router.put("/settings")
def put_settings(body: Settings, user: str = Depends(current_user)):
    if body.mode not in MODES:
        raise HTTPException(422, "Unknown setting.")
    with _LOCK:
        d = load()
        old = d["mode"]
        d["mode"] = body.mode
        save(d)
    if old != body.mode:
        _audit(user, "wall-screen", **{"from": old, "to": body.mode})
    return _out(d)


class ItTool(BaseModel):
    app: str
    on: bool


@router.put("/it-tools")
def put_it_tool(body: ItTool, user: str = Depends(current_user)):
    """Mark a remote-control program as the organisation's IT tool (no remote-control alert while allowed), or not."""
    from . import apps
    risky = apps.abused()
    if body.app not in risky:
        raise HTTPException(422, f"{body.app[:40]!r} is not one of the remote-control programs.")
    with _LOCK:
        d = load()
        was = body.app in d["it_tools"]
        d["it_tools"] = sorted((set(d["it_tools"]) | {body.app}) if body.on else (set(d["it_tools"]) - {body.app}))
        save(d)
    if was != body.on:
        _audit(user, "it-tool", app=body.app, name=risky[body.app], on=body.on)
    return {"it_tools": d["it_tools"]}


class Keep(BaseModel):
    hours: int


@router.put("/keep")
def put_keep(body: Keep, user: str = Depends(admin_user)):
    """How long an alert stays on the wall (and in email alerts' view) after it was last seen."""
    if body.hours not in KEEP_HOURS:
        raise HTTPException(422, "Choose 1, 2, 4, 8, 12 or 24 hours.")
    with _LOCK:
        d = load()
        old = d["keep_hours"]
        d["keep_hours"] = body.hours
        save(d)
    if old != body.hours:
        _audit(user, "wall-keep", **{"from": old, "to": body.hours})
    return _out(d)


@router.post("/key")
def new_key(user: str = Depends(current_user)):
    with _LOCK:
        d = load()
        d["key"] = secrets.token_urlsafe(24)
        save(d)
    _audit(user, "wall-screen-key")
    return _out(d)


class Handled(BaseModel):
    id: str | None = None  # None: everything shown now


@router.post("/handled")
def mark_handled(body: Handled, user: str = Depends(current_user)):
    now = int(time.time())
    with _LOCK:
        d = load()
        if body.id:
            if len(body.id) > 400:
                raise HTTPException(422, "Unknown alert.")
            d["handled"][body.id] = now
        else:
            d["handled_all"] = now
        save(d)
    _audit(user, "alert-handled", alert=body.id or "all")
    return {"ok": True}
