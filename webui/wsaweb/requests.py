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
        for path in paths:
            try:
                # written by the block page's own user: never follow a link or block on a pipe it left here
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as f:
                    st = os.fstat(f.fileno())
                    data = f.read(4097) if stat.S_ISREG(st.st_mode) else b""
                if 0 < len(data) <= 4096:
                    r = _valid(json.loads(data))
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
    out, sent = [], {}
    for r in list(reversed(items))[:200]:
        extra = {}
        if r["status"] == "pending":
            # one question per site, and none after the filter fails to answer (each can wait 3 s)
            if r["site"] not in sent and None not in sent.values():
                sent[r["site"]] = redirects(r["site"])
            extra["redirects"] = sent.get(r["site"]) or []
        out.append({**r, "name": ident.admin_name(r["client"]) or ident.auto_name(r["client"]),
                    "user": ident.user(r["client"]) if hasattr(ident, "user") else None, **extra})
    return {"enabled": enabled(), "pending": sum(r["status"] == "pending" for r in items), "items": out}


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
    also: list[str] = Field(default=[], max_length=5)  # allow: also the sites it sends people to (see redirects)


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
    if body.decision == "allow":
        from . import tempallow
        tempallow.until_of(body.span)
        group = body.group or r["group"]
        if not group:
            raise HTTPException(422, "Choose the policy group to allow it for.")
        seen = (redirects(r["site"]) or []) if body.also else []
        also = [x for x in dict.fromkeys(a.strip().lower() for a in body.also) if x in seen]
        if len(also) != len(set(body.also)):
            raise HTTPException(422, "Only the sites this one sends people to can be allowed with it.")
        r["until"] = tempallow.allow(group, r["site"], body.span, user)["until"]
        for x in also:
            tempallow.allow(group, x, body.span, user)
        r["allowed_for"] = group
        if also:
            r["also"] = also
    with _LOCK:
        items = _load()
        for x in items:
            if x["id"] == rid:
                x.update({"status": "allowed" if body.decision == "allow" else "declined", "by": user,
                          "decided": int(time.time()), "note": _text(body.note, 300),
                          **({"allowed_for": r["allowed_for"]} if "allowed_for" in r else {}),
                          **({"also": r["also"]} if r.get("also") else {}),
                          **({"until": r["until"]} if r.get("until") else {})})
                r = x
        _save(items)
    _audit(user, what=body.decision, site=r["site"], device=r["client"], group=r.get("allowed_for"),
           **({"also": r["also"]} if r.get("also") else {}))
    return r
