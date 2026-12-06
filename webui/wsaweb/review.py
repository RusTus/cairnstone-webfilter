"""Review before Block: every site the policy blocks (in Audit only: would block) over the last days, most hits first,
so an administrator can allow the mistakes before switching from Audit to Block - and nobody is surprised.

From the hourly history (history.py): per site, its category, hits, devices and people, and the policy groups those
devices are in (from their newest lookups). Each line: Allow (adds the site to a group's Always allow list) or Keep
blocked (marked as looked at, so the list shrinks to what is left to decide). Security categories (malware, phishing...)
are marked: allowing one is possible but asked twice.
"""
import json
import os
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, current_user

router = APIRouter(prefix="/api/review")
FILE = os.path.join(STATE_DIR, "review.json")
_LOCK = threading.Lock()
MAX_SITES = 300


def _load() -> dict:
    try:
        with open(FILE) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(d: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".review-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, FILE)


def _groups_of_clients() -> dict[str, str]:
    """Address -> the policy group its newest lookup was filtered with."""
    from . import activity
    out: dict[str, str] = {}
    for e in activity.STORE.snapshot():
        if e.group and e.kind == "dns":
            out[e.client] = e.group
    return out


def collect(days: int) -> dict:
    from . import history, policy
    since = int(time.time()) - days * 86400
    with history._LOCK:
        db = history.connect()
        try:
            rows = db.execute(
                "SELECT site, MAX(category), SUM(blocks), GROUP_CONCAT(DISTINCT client), GROUP_CONCAT(DISTINCT user), "
                "MAX(hour) FROM hourly WHERE hour >= ? AND blocks > 0 AND category NOT IN ('', 'quic') "
                "GROUP BY site ORDER BY SUM(blocks) DESC LIMIT ?", (since, MAX_SITES)).fetchall()
        finally:
            db.close()
    pol = policy.get_policy("")
    names = [g["name"] for g in pol["groups"]]
    allowed = {g["name"]: {a.lower() for a in g.get("allow", [])} for g in pol["groups"]}
    grp = _groups_of_clients()
    marks = _load()
    sites = []
    for site, cat, hits, clients, people, last in rows:
        cl = sorted(set((clients or "").split(",")) - {""})
        gs = sorted({grp.get(c) or (names[0] if names else "") for c in cl} - {""})
        allowed_in = [g for g in gs if site in allowed.get(g, set()) or any(site.endswith("." + a) for a in allowed.get(g, set()))]
        m = marks.get(site)
        sites.append({"site": site, "category": cat, "hits": hits, "devices": len(cl), "clients": cl[:20],
                      "people": sorted(set((people or "").split(",")) - {""})[:12], "last": last, "groups": gs,
                      "allowed": allowed_in, "security": cat in policy.HARD,
                      "kept": m if m and m.get("kind") == "keep" else None})
    todo = [s for s in sites if not s["kept"] and set(s["allowed"]) != set(s["groups"])]
    return {"mode": pol["mode"], "days": days, "sites": sites, "todo": len(todo), "groups": names}


@router.get("")
def get_review(days: int = Query(7, ge=1, le=90), user: str = Depends(current_user)):
    return collect(days)


class Allow(BaseModel):
    site: str = Field(min_length=1, max_length=253)
    groups: list[str] = Field(min_length=1, max_length=50)
    span: str = Field(default="", max_length=8)  # "" for good, or 1h / today / week (tempallow.py)


@router.post("/allow")
def allow(body: Allow, user: str = Depends(admin_user)):
    from . import tempallow
    tempallow.until_of(body.span)  # refuses a bad span before anything changes
    res = [tempallow.allow(g, body.site, body.span, user) for g in body.groups]
    out = [r["site"] for r in res]
    with _LOCK:
        d = _load()
        d.pop(body.site, None)
        _save(d)
    return {"site": out[0], "groups": body.groups, "until": res[0]["until"],
            "already": [g for g, r in zip(body.groups, res) if r.get("already")]}


class Keep(BaseModel):
    site: str = Field(min_length=1, max_length=253)
    keep: bool = True


@router.post("/keep")
def keep(body: Keep, user: str = Depends(admin_user)):
    """Keep blocked (looked at, meant to be blocked); keep=false puts it back on the list."""
    with _LOCK:
        d = _load()
        if body.keep:
            d[body.site.lower()] = {"kind": "keep", "user": user, "t": int(time.time())}
        elif d.pop(body.site.lower(), None) is None:
            raise HTTPException(404, "That site is not marked.")
        if len(d) > 5000:
            d = dict(sorted(d.items(), key=lambda kv: -kv[1].get("t", 0))[:5000])
        _save(d)
    return {"ok": True}
