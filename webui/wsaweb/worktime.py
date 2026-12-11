"""Work time: how much of a person's time in front of a browser page went on work, for Usage for a person.

The browser extension reports how long each page was in front ("active" events in pages.jsonl). Each site is then
counted as Work, Neutral or Not work, per policy group:
  1. the group's Work sites / Not-work sites lists (a site and the names under it; the longest match wins),
  2. else the mark on the site's category (games, social networks... are Not work out of the box),
  3. else Neutral.
Most work sites are in no category, so the Work sites list starts with common work tools, and Usage for a person
has one-click "Count as work / not work" buttons on the person's sites.

Time in other programs comes from the Windows agent (agent.py): each program is counted by the group's Work
programs / Not-work programs lists, else by the mark on its kind in the app catalogue (appcat.py: Office, Games...).
Browser time is counted by the pages the extension reported; browser time the agent saw but the extension did not
explain (no extension, or a page it does not report) is Neutral. Idle and locked time are shown apart, never as work.

Saved in STATE_DIR/worktime.json: {"groups": {group: {"marks": {category: mark}, "work_sites": [], "not_sites": [],
"app_marks": {app category: mark}, "work_apps": [], "not_apps": []}}}.
"""
import json
import os
import re
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit, current_user

router = APIRouter(prefix="/api/worktime")
FILE = os.path.join(STATE_DIR, "worktime.json")
_LOCK = threading.Lock()
MARKS = ("work", "neutral", "not")
UNCAT = ""      # the mark for sites in no category
CATEGORIES = ("malware", "phishing", "cryptojacking", "gambling", "games", "dating", "social_networks", "warez",
              "filehosting", "vpn", "doh", "banking", "adult", "newly_registered", "threats")
DEFAULT_MARKS = {"games": "not", "social_networks": "not", "gambling": "not", "dating": "not", "adult": "not",
                 "warez": "not"}
STARTER = ["office.com", "office365.com", "microsoft365.com", "sharepoint.com", "teams.microsoft.com",
           "outlook.office.com", "onedrive.com", "docs.google.com", "drive.google.com", "mail.google.com",
           "calendar.google.com", "slack.com", "zoom.us", "webex.com", "atlassian.net", "github.com",
           "salesforce.com", "servicenow.com", "adobe.com"]
SITE_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
MAX_SITES = 500
DEFAULT_APP_MARKS = {"office": "work", "business": "work", "development": "work", "design": "work",
                     "engineering": "work", "communication": "work", "games": "not", "media": "not", "social": "not"}
BROWSER_ROW = "(pages not reported)"


def _load() -> dict:
    try:
        with open(FILE) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(d: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".worktime-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, FILE)


def _group_names() -> list[str]:
    from . import policy
    try:
        return [g["name"] for g in policy.get_policy("")["groups"]]
    except HTTPException:   # no filter settings file (yet)
        return []


def settings(group: str, saved: dict | None = None) -> dict:
    """A group's settings, defaults filled in."""
    g = ((saved if saved is not None else _load()).get("groups") or {}).get(group) or {}
    marks = {c: DEFAULT_MARKS.get(c, "neutral") for c in (UNCAT, *CATEGORIES)}
    marks.update({c: m for c, m in (g.get("marks") or {}).items() if c in marks and m in MARKS})
    from .appcat import CATEGORIES as APP_CATS
    am = {c: DEFAULT_APP_MARKS.get(c, "neutral") for c in (UNCAT, *APP_CATS)}
    am.update({c: m for c, m in (g.get("app_marks") or {}).items() if c in am and m in MARKS})
    return {"marks": marks, "work_sites": list(g.get("work_sites", STARTER)), "not_sites": list(g.get("not_sites", [])),
            "app_marks": am, "work_apps": list(g.get("work_apps", [])), "not_apps": list(g.get("not_apps", []))}


def _clean_apps(apps: list[str]) -> list[str]:
    from .appcat import clean
    out = []
    for a in apps:
        if a.strip():
            a = clean(a)
            if a not in out:
                out.append(a)
    return out[:MAX_SITES]


def app_mark_of(app: str, category: str, st: dict) -> tuple[str, str]:
    """(mark, why) for one program: why is 'work list', 'not-work list' or 'category'."""
    if app in st["work_apps"]:
        return "work", "work list"
    if app in st["not_apps"]:
        return "not", "not-work list"
    return st["app_marks"].get(category or UNCAT, "neutral"), "category"


def _clean_sites(sites: list[str]) -> list[str]:
    out = []
    for s in sites:
        s = s.strip().lower().rstrip(".")
        s = s[4:] if s.startswith("www.") else s
        if not s:
            continue
        if not SITE_RE.match(s):
            raise HTTPException(422, f"Not a site name: {s}")
        if s not in out:
            out.append(s)
    return out[:MAX_SITES]


def _match(host: str, sites: list[str]) -> str:
    return max((s for s in sites if host == s or host.endswith("." + s)), key=len, default="")


def mark_of(host: str, category: str, st: dict) -> tuple[str, str]:
    """(mark, why) for one host: why is 'work list', 'not-work list' or 'category'."""
    w, n = _match(host, st["work_sites"]), _match(host, st["not_sites"])
    if w or n:
        return ("work", "work list") if len(w) >= len(n) else ("not", "not-work list")
    return st["marks"].get(category or UNCAT, "neutral"), "category"


def norm_user(name: str) -> str:
    """DOMAIN\\name, name@domain and Name are the same person."""
    n = (name or "").strip().lower()
    return n.rsplit("\\", 1)[-1].split("@", 1)[0]


def group_of(ips: list[str]) -> str:
    """The policy group the person's most-used device was filtered with (else the first group)."""
    names = _group_names()
    try:
        from .review import _groups_of_clients
        grp = _groups_of_clients()
    except Exception:   # noqa: BLE001 - falls back to the first group
        grp = {}
    for ip in ips:
        if grp.get(ip) in names:
            return grp[ip]
    return names[0] if names else ""


def split(db, person: str, ips: list[str], since: int, until: int, group: str, events: list[dict] | None = None,
          records: list[dict] | None = None) -> dict:
    """Seconds in front per day as work / neutral / not work (plus idle and locked), the totals and the sites and
    programs behind them. events: the extension's (pages.jsonl); records: the agent's (apps.jsonl)."""
    from . import extension
    from .devices import site_of
    st = settings(group)
    me, ipset = norm_user(person), set(ips)
    front: dict[str, int] = {}
    tz = time.localtime().tm_gmtoff
    per_day: dict[int, dict[str, int]] = {}
    hits = []
    for e in events if events is not None else extension._tail():
        if e.get("k") != "active" or not since <= e.get("t", 0) < until:
            continue
        said = e.get("user")
        if (norm_user(said) != me) if said else (e.get("ip") not in ipset):
            continue
        host = extension.host_of(e.get("url", ""))
        secs = int(e.get("secs", 0) or 0)
        if not host or secs <= 0:
            continue
        hits.append((e["t"], host, secs))
        front[host] = front.get(host, 0) + secs
    sites = sorted({site_of(h) for h in front})
    cats: dict[str, str] = {}
    for i in range(0, len(sites), 500):
        part = sites[i:i + 500]
        cats.update(db.execute(f"SELECT site, MAX(category) FROM hourly WHERE site IN ({','.join('?' * len(part))}) "
                               "AND category NOT IN ('', 'quic') GROUP BY site", part).fetchall())
    marked = {h: (*mark_of(h, cats.get(site_of(h), ""), st), cats.get(site_of(h), "")) for h in front}
    def day_of(t):
        d = ((int(t) + tz) // 86400) * 86400 - tz
        return d, per_day.setdefault(d, {"work": 0, "neutral": 0, "not": 0, "idle": 0, "locked": 0})

    web_day: dict[int, int] = {}
    for t, host, secs in hits:
        d, day = day_of(t)
        day[marked[host][0]] += secs
        web_day[d] = web_day.get(d, 0) + secs
    # programs, from the Windows agent
    from . import agent, appcat
    cat = appcat.table()
    progs: dict[str, int] = {}
    browser_day: dict[int, int] = {}
    seen_agent = False
    for r in records if records is not None else agent._tail():
        if not since <= r.get("t", 0) < until:
            continue
        said = r.get("user")
        if (norm_user(said) != me) if said else (r.get("ip") not in ipset):
            continue
        seen_agent = True
        d, day = day_of(r["t"])
        day["idle"] += int(r.get("idle", 0) or 0)
        day["locked"] += int(r.get("locked", 0) or 0)
        a, act = r.get("app") or "", int(r.get("active", 0) or 0)
        if not a or act <= 0:
            continue
        if r.get("browser") or cat.get(a) == "browser":
            browser_day[d] = browser_day.get(d, 0) + act
            continue
        day[app_mark_of(a, cat.get(a, ""), st)[0]] += act
        progs[a] = progs.get(a, 0) + act
    unexplained = 0
    for d, secs in browser_day.items():
        extra = secs - web_day.get(d, 0)   # browser in front, but no page reported for that time
        if extra > 0:
            per_day[d]["neutral"] += extra
            unexplained += extra
    apps_out = [{"app": a, "secs": s, "category": cat.get(a) or None, "mark": app_mark_of(a, cat.get(a, ""), st)[0],
                 "why": app_mark_of(a, cat.get(a, ""), st)[1]} for a, s in sorted(progs.items(), key=lambda x: -x[1])[:30]]
    if unexplained:
        apps_out.append({"app": BROWSER_ROW, "secs": unexplained, "category": "browser", "mark": "neutral",
                         "why": "browser", "fixed": True})
        apps_out.sort(key=lambda x: -x["secs"])
    totals = {m: sum(d[m] for d in per_day.values()) for m in MARKS}
    allsecs = sum(totals.values())
    by_site: dict[str, dict] = {}
    for h, secs in front.items():
        s = site_of(h)
        x = by_site.setdefault(s, {"site": s, "secs": 0, "category": marked[h][2] or None, "hosts": {}})
        x["secs"] += secs
        x["hosts"][h] = x["hosts"].get(h, 0) + secs
    top = []
    for x in sorted(by_site.values(), key=lambda x: -x["secs"])[:30]:
        main = max(x.pop("hosts").items(), key=lambda kv: kv[1])[0]
        x["mark"], x["why"] = marked[main][:2]
        top.append(x)
    return {"group": group, "groups": _group_names(), "secs": totals, "total": allsecs,
            "pct": round(100 * totals["work"] / allsecs) if allsecs else None,
            "idle": sum(d["idle"] for d in per_day.values()), "locked": sum(d["locked"] for d in per_day.values()),
            "days": [{"t": d, **v} for d, v in sorted(per_day.items())], "sites": top, "apps": apps_out,
            "agent": seen_agent, "browser": bool(hits)}


# ---- settings ----
@router.get("")
def get_worktime(user: str = Depends(current_user)):
    saved = _load()
    from .appcat import CATEGORIES as APP_CATS, NAMES
    return {"categories": [UNCAT, *CATEGORIES], "starter": STARTER,
            "app_categories": [{"id": c, "name": NAMES[c]} for c in APP_CATS],
            "groups": {g: settings(g, saved) for g in _group_names()}}


class Settings(BaseModel):
    marks: dict[str, str] = Field(default_factory=dict)
    work_sites: list[str] = Field(default_factory=list, max_length=MAX_SITES)
    not_sites: list[str] = Field(default_factory=list, max_length=MAX_SITES)
    app_marks: dict[str, str] | None = None     # None: keep what is saved
    work_apps: list[str] | None = Field(None, max_length=MAX_SITES)
    not_apps: list[str] | None = Field(None, max_length=MAX_SITES)


def _known(group: str) -> None:
    if group not in _group_names():
        raise HTTPException(404, "No such policy group.")


@router.put("/{group}")
def put_worktime(group: str, body: Settings, user: str = Depends(admin_user)):
    _known(group)
    bad = [c for c, m in body.marks.items() if c not in (UNCAT, *CATEGORIES) or m not in MARKS]
    if bad:
        raise HTTPException(422, f"Not a category or mark: {', '.join(bad)}")
    from .appcat import CATEGORIES as APP_CATS
    bad = [c for c, m in (body.app_marks or {}).items() if c not in (UNCAT, *APP_CATS) or m not in MARKS]
    if bad:
        raise HTTPException(422, f"Not a program kind or mark: {', '.join(bad)}")
    new = {"marks": dict(body.marks), "work_sites": _clean_sites(body.work_sites), "not_sites": _clean_sites(body.not_sites)}
    for k, v in (("app_marks", body.app_marks), ("work_apps", body.work_apps), ("not_apps", body.not_apps)):
        if v is not None:
            new[k] = dict(v) if k == "app_marks" else _clean_apps(v)
    with _LOCK:
        d = _load()
        old = (d.get("groups") or {}).get(group) or {}
        for k in ("app_marks", "work_apps", "not_apps"):
            if k not in new and k in old:
                new[k] = old[k]
        d.setdefault("groups", {})[group] = new
        _save(d)
    audit(user, "worktime-settings", group=group, work_sites=len(new["work_sites"]), not_sites=len(new["not_sites"]))
    return settings(group)


class SiteMark(BaseModel):
    site: str = Field(min_length=1, max_length=253)
    mark: str = Field(pattern="^(work|not|none)$")


@router.post("/{group}/site")
def mark_site(group: str, body: SiteMark, user: str = Depends(admin_user)):
    """Count one site as work or not work for a group ('none': take it off both lists)."""
    _known(group)
    site = _clean_sites([body.site])[0] if body.site.strip() else ""
    with _LOCK:
        d = _load()
        st = settings(group, d)
        st["work_sites"] = [s for s in st["work_sites"] if s != site]
        st["not_sites"] = [s for s in st["not_sites"] if s != site]
        if body.mark == "work":
            st["work_sites"].append(site)
        elif body.mark == "not":
            st["not_sites"].append(site)
        d.setdefault("groups", {})[group] = st
        _save(d)
    audit(user, "worktime-site", group=group, site=site, mark=body.mark)
    return settings(group)


class AppMark(BaseModel):
    app: str = Field(min_length=1, max_length=260)
    mark: str = Field(pattern="^(work|not|none)$")


@router.post("/{group}/app")
def mark_app(group: str, body: AppMark, user: str = Depends(admin_user)):
    """Count one program as work or not work for a group ('none': by its kind in the app catalogue)."""
    _known(group)
    app = _clean_apps([body.app])[0]
    with _LOCK:
        d = _load()
        st = settings(group, d)
        st["work_apps"] = [a for a in st["work_apps"] if a != app]
        st["not_apps"] = [a for a in st["not_apps"] if a != app]
        if body.mark == "work":
            st["work_apps"].append(app)
        elif body.mark == "not":
            st["not_apps"].append(app)
        d.setdefault("groups", {})[group] = st
        _save(d)
    audit(user, "worktime-app", group=group, app=app, mark=body.mark)
    return settings(group)
