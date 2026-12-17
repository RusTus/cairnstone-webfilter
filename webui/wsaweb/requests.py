"""Access requests from the block page: people ask for a blocked site, the admin allows it (the site goes on the
Always allow list of the person's policy group) or declines.

The block page writes each request as one file into SPOOL (it runs as its own unprivileged user); this picks them
up into REQUESTS, keeping the last KEEP. Whether the block page offers the form: CONF ({"enabled": bool}).
Pending requests also show on the wall screen (and so go out as alerts).
"""
import ipaddress
import json
import os
import stat
import re
import secrets
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, current_user

SPOOL = os.environ.get("WSA_REQUESTS_DIR", "/var/lib/wsa-requests")
CONF = os.environ.get("WSA_REQUESTS_CONF", "/etc/wsa/requests.json")
REQUESTS = os.path.join(STATE_DIR, "requests.json")
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
KEEP = 500
SITE = re.compile(r"^[a-z0-9_.-]{1,253}$")

router = APIRouter(prefix="/api/requests")
_LOCK = threading.Lock()


def enabled() -> bool:
    try:
        with open(CONF) as f:
            return bool(json.load(f).get("enabled", True))
    except (OSError, ValueError, AttributeError):
        return True


def _conf() -> dict:
    try:
        with open(CONF) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_conf(d: dict) -> None:
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CONF), prefix=".requests-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.chmod(tmp, 0o644)  # the block page (its own user) reads it
    os.replace(tmp, CONF)


HOST = re.compile(r"[A-Za-z0-9.\-]{1,253}(:\d{1,5})?|\[[0-9A-Fa-f:.]{2,45}\](:\d{1,5})?")


def note_admin_url(host: str) -> None:
    """Remember how admins reach the web interface (the address of their last sign-in): the block page links
    there ("Administrator: allow this site"). Only the address; the link still needs an admin sign-in."""
    if not HOST.fullmatch(host):
        return
    url = f"https://{host}"
    try:
        d = _conf()
        if d.get("admin_url") != url:
            d["admin_url"] = url
            _write_conf(d)
    except OSError:
        pass


def _load() -> list[dict]:
    try:
        with open(REQUESTS) as f:
            d = json.load(f)
        return d if isinstance(d, list) else []
    except (OSError, ValueError):
        return []


def _save(items: list[dict]) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".requests-")
    with os.fdopen(fd, "w") as f:
        json.dump(items[-KEEP:], f)
    os.replace(tmp, REQUESTS)


def _text(v, n: int) -> str:
    return " ".join(str(v or "").split())[:n]


def _valid(r: dict) -> dict | None:
    try:
        ipaddress.ip_address(str(r.get("client")))
        t = int(r["t"])
    except (ValueError, KeyError, TypeError):
        return None
    site = str(r.get("site") or "").lower()
    if not SITE.match(site):
        return None
    frm = str(r.get("from") or "").lower()
    return {"id": secrets.token_hex(6), "t": t, "client": str(r["client"]), "site": site,
            "category": _text(r.get("category"), 40) or None, "group": _text(r.get("group"), 64) or None,
            "who": _text(r.get("who"), 80), "why": _text(r.get("why"), 500), "status": "pending",
            **({"from": frm} if SITE.match(frm) else {}), **({"away": True} if r.get("away") is True else {})}


def redirects(site: str) -> list[str] | None:
    """The other sites `site` sent people to lately (seen by the filter in inspected or proxied traffic); None when
    the filter is not answering."""
    from .explain import _socket
    try:
        d = _socket(f"redirects {site}")
    except HTTPException:  # the filter is not answering: nothing to offer
        return None
    return [x for x in d.get("to") or [] if isinstance(x, str) and SITE.match(x)][:5]


def needed_by(site: str) -> list[str]:
    """Other names `site`'s pages asked for that were blocked (What it needed, the certain ones), most recent first."""
    from .needs import certain
    return [p["host"] for p in certain(site) or [] if p["blocked"]][:10]


def collect() -> list[dict]:
    """Picks up new requests from the block page; returns all of them, oldest first."""
    with _LOCK:
        items = _load()
        from .awayblock import SPOOL as EXT_SPOOL  # Request access from the extension's block page, away
        paths = []
        for spool in (SPOOL, EXT_SPOOL):
            try:
                paths += [os.path.join(spool, n) for n in sorted(os.listdir(spool))
                          if n.endswith(".json") and not n.startswith(".")]
            except OSError:
                pass
        changed = False
        auto = set(auto_declined()) if paths else set()
        for path in paths:
            try:
                # written by the block page's own user: never follow a link or block on a pipe it left here
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as f:
                    st = os.fstat(f.fileno())
                    data = f.read(4097) if stat.S_ISREG(st.st_mode) else b""
                if 0 < len(data) <= 4096:
                    r = _valid(json.loads(data))
                    if r and r["site"] in auto:
                        r.update(status="declined", by="Always decline", decided=int(time.time()))
                    if r and not any(x["status"] == "pending" and x["client"] == r["client"] and x["site"] == r["site"]
                                     for x in items):
                        items.append(r)
                os.unlink(path)
                changed = True
            except (OSError, ValueError):
                try:
                    os.unlink(path)
                except OSError:
                    pass
        if changed:
            _save(items)
        return items


def wall_groups(levels: dict) -> list[dict]:
    """Pending requests, as wall screen alerts."""
    level = levels.get("request", "warning")
    if level == "off":
        return []
    return [{"id": "req|" + r["id"], "kind": "request", "level": level, "device": r["client"], "site": r["site"],
             "category": r["category"], "who": r["who"], "why": r["why"], "count": 1, "first": r["t"], "last": r["t"]}
            for r in collect() if r["status"] == "pending"]


def _audit(user: str, **what) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": "request", **what}) + "\n")
    except OSError:
        pass


@router.get("")
def get_requests(user: str = Depends(current_user)):
    from .devices import Ident
    items = collect()
    ident = Ident()
    out, sent, needed = [], {}, {}
    for r in list(reversed(items))[:200]:
        extra = {}
        if r["status"] == "pending":
            # one question per site, and none after the filter fails to answer (each can wait 3 s)
            if r["site"] not in sent and None not in sent.values():
                sent[r["site"]] = redirects(r["site"])
                if sent[r["site"]] is not None:
                    needed[r["site"]] = needed_by(r["site"])
            extra["redirects"] = sent.get(r["site"]) or []
            extra["needs"] = [x for x in needed.get(r["site"]) or [] if x not in extra["redirects"]]
        out.append({**r, "name": ident.admin_name(r["client"]) or ident.auto_name(r["client"]),
                    "user": ident.user(r["client"]) if hasattr(ident, "user") else None, **extra})
    return {"enabled": enabled(), "pending": sum(r["status"] == "pending" for r in items), "items": out,
            "auto_decline": auto_declined()}


@router.get("/count")
def count(user: str = Depends(current_user)):
    return {"pending": sum(r["status"] == "pending" for r in collect())}


class Settings(BaseModel):
    enabled: bool


@router.put("/settings")
def put_settings(body: Settings, user: str = Depends(current_user)):
    d = _conf()
    d["enabled"] = body.enabled
    _write_conf(d)
    _audit(user, what="settings", enabled=body.enabled)
    return {"enabled": body.enabled}


class Decision(BaseModel):
    decision: str
    group: str = Field(default="", max_length=64)  # allow: for this policy group (default: the person's)
    note: str = Field(default="", max_length=300)
    span: str = Field(default="", max_length=8)  # allow: "" for good, or 1h / today / week
    also: list[str] = Field(default=[], max_length=15)  # allow: also the sites it sends people to (see redirects) or needed
    remember: bool = False   # decline: decline new requests for this site from now on (auto_decline)


AUTO_MAX = 500


def auto_declined() -> list[str]:
    """Sites whose new requests are declined at once (Requests, Always decline). Also read by the block page, which
    then offers no form for them."""
    x = _conf().get("auto_decline")
    return [s for s in x if isinstance(s, str) and SITE.match(s)] if isinstance(x, list) else []


def _remember(sites: list[str], user: str) -> None:
    d = _conf()
    old = auto_declined()
    new = list(dict.fromkeys(old + sites))[-AUTO_MAX:]
    if new != old:
        d["auto_decline"] = new
        _write_conf(d)
        _audit(user, what="always-decline", sites=[s for s in sites if s not in old])


def _apply(answers: dict[str, dict]) -> list[dict]:
    """Writes the answers (request id -> fields) to the requests file; returns the answered requests."""
    out = []
    with _LOCK:
        items = _load()
        for x in items:
            if x["id"] in answers and x["status"] == "pending":
                x.update(answers[x["id"]])
                out.append(x)
        _save(items)
    return out


def _allow(r: dict, group: str, span: str, also: list[str], user: str, done: dict | None = None) -> dict:
    """Allows a request's site for `group` (once per group and site when `done` is given); the request's new fields."""
    from . import tempallow
    key = (group, r["site"])
    if done is not None and key in done:
        until = done[key]
    else:
        until = tempallow.allow(group, r["site"], span, user)["until"]
        for x in also:
            tempallow.allow(group, x, span, user)
        if done is not None:
            done[key] = until
    return {"status": "allowed", "allowed_for": group, **({"also": also} if also else {}), **({"until": until} if until else {})}


class Bulk(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=200)
    decision: str
    span: str = Field(default="", max_length=8)
    note: str = Field(default="", max_length=300)
    same_site: bool = False
    remember: bool = False


@router.post("/bulk")
def decide_many(body: Bulk, user: str = Depends(current_user)):
    """Answers several waiting requests at once (Requests page, ticked rows): each allowed for its own group, or
    declined; same_site takes in the other waiting requests for the same sites."""
    if body.decision not in ("allow", "decline"):
        raise HTTPException(422, "Allow or decline.")
    from . import tempallow
    if body.decision == "allow":
        tempallow.until_of(body.span)
    items = [x for x in collect() if x["status"] == "pending"]
    chosen = [x for x in items if x["id"] in set(body.ids)]
    if not chosen:
        raise HTTPException(409, "None of these is waiting any more.")
    if body.same_site:
        sites = {x["site"] for x in chosen}
        chosen = [x for x in items if x["site"] in sites]
    if body.decision == "allow" and any(not x["group"] for x in chosen):
        raise HTTPException(422, "Some of these have no policy group: answer those one at a time.")
    now = int(time.time())
    answers, done = {}, {}
    for r in chosen:
        base = {"by": user, "decided": now, "note": _text(body.note, 300)}
        if body.decision == "allow":
            answers[r["id"]] = {**base, **_allow(r, r["group"], body.span, [], user, done)}
        else:
            answers[r["id"]] = {**base, "status": "declined"}
    out = _apply(answers)
    sites = sorted({r["site"] for r in out})
    if body.decision == "decline" and body.remember:
        _remember(sites, user)
    _audit(user, what=body.decision, sites=sites, n=len(out))
    return {"answered": len(out), "sites": sites}


class Forget(BaseModel):
    sites: list[str] = Field(default=[], max_length=AUTO_MAX)


@router.put("/auto-decline")
def put_auto_decline(body: Forget, user: str = Depends(current_user)):
    """The Always decline list, as kept (Requests page: Remove)."""
    d = _conf()
    keep = [s for s in auto_declined() if s in set(body.sites)]
    d["auto_decline"] = keep
    _write_conf(d)
    _audit(user, what="always-decline-list", sites=keep)
    return {"auto_decline": keep}


@router.post("/{rid}")
def decide(rid: str, body: Decision, user: str = Depends(current_user)):
    if body.decision not in ("allow", "decline"):
        raise HTTPException(422, "Allow or decline.")
    items = collect()
    r = next((x for x in items if x["id"] == rid), None)
    if not r:
        raise HTTPException(404, "No such request.")
    if r["status"] != "pending":
        raise HTTPException(409, "This request was already answered.")
    fields = {"status": "declined"}
    if body.decision == "allow":
        from . import tempallow
        tempallow.until_of(body.span)
        group = body.group or r["group"]
        if not group:
            raise HTTPException(422, "Choose the policy group to allow it for.")
        seen = [*(redirects(r["site"]) or []), *needed_by(r["site"])] if body.also else []
        also = [x for x in dict.fromkeys(a.strip().lower() for a in body.also) if x in seen]
        if len(also) != len(set(body.also)):
            raise HTTPException(422, "Only the sites this one sends people to, or that its pages needed, can be allowed with it.")
        fields = _allow(r, group, body.span, also, user)
    got = _apply({rid: {**fields, "by": user, "decided": int(time.time()), "note": _text(body.note, 300)}})
    if not got:
        raise HTTPException(409, "This request was already answered.")
    r = got[0]
    if body.decision == "decline" and body.remember:
        _remember([r["site"]], user)
    _audit(user, what=body.decision, site=r["site"], device=r["client"], group=r.get("allowed_for"),
           **({"also": r["also"]} if r.get("also") else {}))
    return r
