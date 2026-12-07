"""Blocking while away (docs/PLAN-OFF-NETWORK.md, step 2): the browser extension blocks by itself what the laptop's
policy group blocks, when the laptop is not in the office (its office address does not answer). In the office it does
nothing: the box filters as always. Off unless the administrator turns it on (Settings, Browser extension): then
away laptops only report, like Monitor.

What the extension gets:
- the rules of its laptop's group (GET /api/ext/rules): the Always allow / Always block lists, the blocked categories
  with their schedules and actions (Block / Warn / Monitor), Lockdown, Audit only, and the block page's texts;
- the away filter (GET /api/ext/filter): a compact copy of the category lists (wsa-dns away-filter; about 2.5 bytes a
  site name), built here in the background when the lists or the corrections change, fetched by the extension only
  when it changed;
- the real answer for a site the away filter matched (GET /api/ext/check): the filter can match a site by chance
  (about once in 2,000), so the block page asks the box when it can and opens the site when the box says so;
- Request access from away (POST /api/ext/request): joins the requests from the block page (Requests page).

All need the browser's own key (or the shared key from inside), on both listeners (the away one: wsa-away.service).
The laptop's group is the one the box last saw it in, in the office (by its address or its signed-in user).
"""
import hashlib
import json
import os
import re
import secrets
import subprocess
import threading
import time

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from . import extension as ext
from .auth import STATE_DIR

router = APIRouter(prefix="/api/ext")
FILTER = os.path.join(STATE_DIR, "away-filter.wxf")
META = FILTER + ".json"
SPOOL = os.path.join(STATE_DIR, "ext-requests")   # Request access from away (requests.collect picks them up)
SITE = re.compile(r"^(?=.{1,253}$)[a-z0-9_-]+(\.[a-z0-9_-]+)+$")
CHECK_EVERY = 300
_build_lock = threading.Lock()
_state: dict = {"tried": 0.0, "error": ""}


def on(d: dict | None = None) -> bool:
    d = ext._load() if d is None else d
    return bool(d.get("enabled") and d.get("away_block") is True)


# ---- the away filter ----
def _cfg() -> dict:
    from .policy import _read
    return _read()[0]


def signature(cfg: dict) -> str:
    """Changes when what goes into the filter may have: a list file, the corrections, the categories groups block."""
    h = hashlib.sha256()
    for item in cfg.get("list", []) or []:
        p = str(item.get("path", ""))
        try:
            st = os.stat(p)
            h.update(f"{item.get('category')} {p} {st.st_mtime_ns} {st.st_size}\n".encode())
        except OSError:
            h.update(f"{item.get('category')} {p} -\n".encode())
    h.update(json.dumps(sorted((c.get("site", ""), c.get("category", "")) for c in cfg.get("correction", []) or []))
             .encode())
    blocked = set()
    for g in cfg.get("group", []) or []:
        blocked.update(g.get("block_categories", []) or [])
        for s in g.get("schedule", []) or []:
            blocked.update(s.get("block_categories", []) or [])
    h.update(json.dumps(sorted(blocked)).encode())
    return h.hexdigest()[:16]


def meta() -> dict:
    try:
        with open(META) as f:
            m = json.load(f)
        return m if isinstance(m, dict) and os.path.exists(FILTER) else {}
    except (OSError, ValueError):
        return {}


def build_now(sig: str) -> dict:
    """Build the filter (a few seconds; about as much memory as the filter itself while it loads the lists)."""
    from .policy import DNS_BIN, FILTER as CONF
    os.makedirs(STATE_DIR, exist_ok=True)
    try:
        r = subprocess.run(["nice", "-n", "10", DNS_BIN, "--config", CONF, "away-filter", FILTER],
                           capture_output=True, text=True, timeout=900)
        out = json.loads(r.stdout.strip().splitlines()[-1]) if r.returncode == 0 and r.stdout.strip() else None
    except (OSError, subprocess.SubprocessError, ValueError):
        out = None
    if not isinstance(out, dict):
        _state["error"] = "The filter could not build the away filter (is it up to date?)."
        return {}
    h = hashlib.sha256()
    with open(FILTER, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    m = {"sig": sig, "version": h.hexdigest()[:16], "bytes": out.get("bytes"), "names": out.get("names"),
         "categories": out.get("categories", []), "t": int(time.time())}
    tmp = META + ".new"
    with open(tmp, "w") as f:
        json.dump(m, f)
    os.replace(tmp, META)
    _state["error"] = ""
    return m


def refresh(wait: bool = False) -> None:
    """Rebuild when something that goes into it changed (only when blocking while away is on)."""
    if not on():
        return
    try:
        sig = signature(_cfg())
    except HTTPException:
        return
    if meta().get("sig") == sig or not _build_lock.acquire(blocking=False):
        return

    def run():
        try:
            _state["tried"] = time.time()
            build_now(sig)
        finally:
            _build_lock.release()
    if wait:
        run()
    else:
        threading.Thread(target=run, daemon=True, name="away-filter").start()


def start() -> None:
    """In the web interface only (the away listener has too little memory to build it): every few minutes."""
    def loop():
        time.sleep(30)
        while True:
            try:
                refresh(wait=True)
            except Exception:  # noqa: BLE001 (keep the loop going)
                pass
            time.sleep(CHECK_EVERY)
    threading.Thread(target=loop, daemon=True, name="away-filter-loop").start()


def status() -> dict:
    m = meta()
    return {"block": on(), "filter_t": m.get("t"), "filter_bytes": m.get("bytes"), "filter_names": m.get("names"),
            "filter_error": _state["error"] or None}


# ---- which group ----
def _group_by_address(ip: str) -> str | None:
    from .explain import _socket
    try:
        g = _socket(f"explain {ip} wsa-rules.invalid").get("group")
    except HTTPException:
        return None
    return g if isinstance(g, str) else None


def group_for(request: Request, inst: str | None, away: bool) -> str | None:
    """In the office: the group the box puts its address in now (remembered for the browser). Away: the one
    remembered, else the one of its last office address."""
    ip = request.client.host if request.client else ""
    known = ext.installs().get(inst or "", {})
    if not away:
        g = _group_by_address(ip)
        if inst and g and g != known.get("group"):
            def change(data):
                if inst in data:
                    data[inst]["group"] = g
            ext._change_installs(change)
        return g or known.get("group")
    return known.get("group") or (_group_by_address(known["ip"]) if known.get("ip") else None)


# ---- the rules ----
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _hm(s: str) -> int:
    h, m = str(s).split(":")
    return int(h) * 60 + int(m)


KEYS = ("category", "policy", "time", "ask_intro", "ask_contact", "your_name", "why_need", "ask_button", "continue",
        "opens_for", "page_blocked", "page_sure", "sent", "sent_text", "say_why", "away_blocked", "away_unreached")


def _texts() -> dict:
    """Branding and the texts for the extension's block page. With Settings, Language on "Each visitor's own" (auto),
    every language too, for the page to pick from the browser's own languages as the box's block page does."""
    from . import branding
    bp = branding.blockpage()
    b = bp.brand()

    def one(lang: str) -> dict:
        t = bp.T(lang)
        out = {**bp.texts(b, t), **{k: t.get(k, "") for k in KEYS}}
        out["cats"] = {c: bp.label_of(c, t) for c in t.get("cats", {})}
        return out

    main = bp.pick_language("")  # (auto: the fallback)
    d = {"name": b.get("name", ""), "contact": b.get("contact", ""), "theme": b.get("theme", ""), "texts": one(main),
         "lang": main}
    if bp.language()["people"] == "auto":
        d["langs"] = {code: one(code) for code in bp.TEXT}
    return d


SECURITY_ONLY = ["malware", "phishing", "cryptojacking", "threats"]   # (policy.HARD without deny-list and doh)


def rules_for(group: str | None, scope: str = "group") -> dict:
    """The rules for a laptop in `group` while away. scope "security" (Settings, Browser extension: Only security
    threats): the security categories only, plus the group's Always allow list (so a site let through in the office
    is let through away too); everything else is left alone off the network."""
    from .policy import HARD
    cfg = _cfg()
    g = next((x for x in cfg.get("group", []) if x.get("name") == group), None) if group else None
    m = meta()
    out = {"block": True, "group": g.get("name") if g else None, "hard": list(HARD), "scope": scope,
           "audit": bool(cfg.get("audit") or (g or {}).get("audit")), "warn_minutes": int(cfg.get("warn_minutes", 10)),
           "filter": {"version": m.get("version"), "bytes": m.get("bytes")} if m else None}
    if g and scope == "security":
        out.update(allow=g.get("allow", []), deny=[], base=list(SECURITY_ONLY), schedules=[], actions={},
                   allow_only=False, safe_search=False)
    elif g:
        schedules = []
        for s in g.get("schedule", []) or []:
            try:
                days = [DAYS.index(d) for d in s.get("days", [])] or list(range(7))
                schedules.append({"days": days, "from": _hm(s["from"]), "to": _hm(s["to"]),
                                  "block": s.get("block_categories", []),
                                  "allow": [c for c in s.get("allow_categories", []) if c not in HARD]})
            except (KeyError, ValueError):
                continue
        actions = {}
        for a in g.get("category_actions", []) or []:
            c, _, act = a.partition("=")
            if act in ("warn", "monitor", "block") and c not in HARD:
                actions[c] = act
        out.update(allow=g.get("allow", []), deny=g.get("deny", []), base=g.get("block_categories", []),
                   schedules=schedules, actions=actions, allow_only=bool(g.get("allow_only")),
                   safe_search=bool(g.get("safe_search")))
    else:  # a laptop the box never saw in the office: the security categories only
        out.update(allow=[], deny=[], base=list(SECURITY_ONLY), schedules=[], actions={},
                   allow_only=False, safe_search=False)
    from .requests import enabled as requests_on
    out.update(_texts(), requests=requests_on())
    out["v"] = hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest()[:16]
    return out


def rules(request: Request, listener_away: bool) -> dict:
    d = ext._load()
    inst, away = ext._who(request, d, listener_away)
    if not on(d):
        return {"block": False, "v": "off"}
    return rules_for(group_for(request, inst, away), "security" if d.get("away_scope") == "security" else "group")


def filter_file(request: Request, listener_away: bool):
    d = ext._load()
    ext._who(request, d, listener_away)
    m = meta()
    if not on(d) or not m:
        raise HTTPException(404, "Not built yet.")
    etag = f'"{m["version"]}"'
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers={"ETag": etag})
    return FileResponse(FILTER, media_type="application/octet-stream", headers={"ETag": etag})


def check(request: Request, site: str, listener_away: bool) -> dict:
    """The box's own answer for a site the away filter matched."""
    from .explain import _socket
    d = ext._load()
    inst, away = ext._who(request, d, listener_away)
    site = site.strip().lower().rstrip(".")
    if not SITE.fullmatch(site):
        raise HTTPException(422, "Not a site name.")
    ext._rate("check", inst or (request.client.host if request.client else ""), 600)
    group = group_for(request, inst, away)
    ans = _socket(f"explain-all {site}")
    for g in ans.get("groups", []) if isinstance(ans, dict) else []:
        if g.get("group") == group:
            v = g.get("verdict")
            if d.get("away_scope") == "security" and g.get("category") not in SECURITY_ONLY:
                break   # (only security threats while away)
            return {"site": site, "block": v == "block" and not g.get("audited"), "warn": v == "warn",
                    "category": g.get("category")}
    return {"site": site, "block": False, "warn": False, "category": None}


class Ask(BaseModel):
    site: str = Field(max_length=253)
    who: str = Field("", max_length=80)
    why: str = Field("", max_length=500)
    category: str = Field("", max_length=40)
    t: int = 0


def ask(request: Request, body: Ask, listener_away: bool) -> dict:
    """Request access from the extension's block page: one file in the spool, picked up by the Requests page."""
    d = ext._load()
    inst, away = ext._who(request, d, listener_away)
    site = body.site.strip().lower().rstrip(".")
    if not SITE.fullmatch(site):
        raise HTTPException(422, "Not a site name.")
    ext._rate("ask", inst or (request.client.host if request.client else ""), 20)
    known = ext.installs().get(inst or "", {})
    ip = known.get("ip") if away else (request.client.host if request.client else "")
    who = " ".join(body.who.split())[:60]
    if known.get("computer"):
        who = f"{who} ({known['computer']})" if who else known["computer"]
    now = int(time.time())
    r = {"t": body.t if now - 14 * 86400 < body.t <= now + 300 else now, "client": ip or "0.0.0.0", "site": site,
         "category": body.category or None, "group": group_for(request, inst, away), "who": who, "why": body.why,
         "away": bool(away)}
    os.makedirs(SPOOL, exist_ok=True)
    tmp = os.path.join(SPOOL, f".{secrets.token_hex(8)}")
    with open(tmp, "w") as f:
        json.dump(r, f)
    os.replace(tmp, os.path.join(SPOOL, f"{now}-{secrets.token_hex(6)}.json"))
    return {"ok": True}


# ---- the office listener (the away one has its own routes in away.py) ----
@router.get("/here")
def here():
    """Answered only on the office address: the extension is in the office (the box filters; it does nothing)."""
    return {"here": True}


@router.get("/rules")
def rules_here(request: Request):
    return rules(request, False)


@router.get("/filter")
def filter_here(request: Request):
    return filter_file(request, False)


@router.get("/check")
def check_here(request: Request, site: str = Query(..., max_length=253)):
    return check(request, site, False)


@router.post("/request")
def ask_here(request: Request, body: Ask):
    return ask(request, body, False)
