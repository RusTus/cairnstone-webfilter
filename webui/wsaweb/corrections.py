"""Category corrections: a site the downloaded lists put in the wrong category (a magazine listed as Adult).

An administrator puts the site in the right category, or in none. It counts for the site and everything under it, in
every policy group, and stays through the daily list downloads (the filter applies it after loading the lists).

Written to the filter's settings as [[correction]] tables (site, category); who made each one, when and why is kept
next to them in STATE_DIR/corrections.json.
"""
import json
import os
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit, current_user
from .explain import _site

META = os.path.join(STATE_DIR, "corrections.json")
MAX = 5000
BULK_MAX = 2000
# (the lists a correction must never empty: moving a site out of these would unblock it)
NEVER = ("malware", "phishing", "cryptojacking", "threats", "newly_registered")
router = APIRouter(prefix="/api/corrections")
_LOCK = threading.Lock()


def _meta() -> dict:
    try:
        with open(META) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_meta(d: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".corrections-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, META)


def categories(cfg: dict) -> list[str]:
    """The categories the filter has lists for."""
    out = []
    for x in cfg.get("list") or []:
        c = x.get("category")
        if isinstance(c, str) and c and c not in out:
            out.append(c)
    return out


def _items(cfg: dict) -> list[dict]:
    meta = _meta()
    return [{"site": c.get("site", ""), "category": c.get("category", ""), **meta.get(c.get("site", ""), {})}
            for c in cfg.get("correction") or []]


@router.get("")
def get_corrections(user: str = Depends(current_user)):
    from . import policy
    cfg, _ = policy._read()
    return {"items": _items(cfg), "categories": categories(cfg)}


def _query(q: str) -> str:
    from .lists import SEARCH_RE
    q = q.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    if not SEARCH_RE.fullmatch(q):
        raise HTTPException(422, "Type part of a site name (letters, digits, dots and dashes; at least 2).")
    return q


class Fix(BaseModel):
    site: str = Field(max_length=300)
    category: str = Field("", max_length=40)   # "" = no category
    note: str = Field("", max_length=200)


def _apply(change) -> dict:
    """Change the [[correction]] tables (change(list) -> list) and reload the filter."""
    from . import policy
    with policy._LOCK:
        cfg, _ = policy._read()
        fixes = [dict(c) for c in cfg.get("correction") or []]
        fixes = change(fixes, cfg)
        cfg.pop("correction", None)
        if fixes:
            cfg["correction"] = fixes
        # (a site and a known category cannot make the settings invalid: no need for the slow full check)
        r = policy._write(cfg, check=False)
    if r.returncode != 0:
        raise HTTPException(500, "Saved, but the filter did not reload: " + r.stderr.strip()[-300:])
    return cfg


@router.post("")
def add(body: Fix, user: str = Depends(admin_user)):
    site = _site(body.site)
    site = site.removeprefix("www.") if site.count(".") > 1 else site
    cat = body.category.strip()

    def change(fixes, cfg):
        if cat and cat not in categories(cfg):
            raise HTTPException(422, "Not one of this box's categories.")
        fixes = [f for f in fixes if f.get("site") != site]
        if len(fixes) >= MAX:
            raise HTTPException(422, f"At most {MAX} corrections.")
        return fixes + [{"site": site, "category": cat}]

    with _LOCK:
        cfg = _apply(change)
        meta = _meta()
        meta[site] = {"by": user, "t": int(time.time()), "note": body.note.strip()}
        _save_meta(meta)
    audit(user, "category-correction", site=site, category=cat or "(none)", note=body.note.strip())
    return {"items": _items(cfg), "categories": categories(cfg)}


@router.delete("/{site}")
def remove(site: str, user: str = Depends(admin_user)):
    site = _site(site)
    site = site.removeprefix("www.") if site.count(".") > 1 else site  # as when it was added

    def change(fixes, cfg):
        if not any(f.get("site") == site for f in fixes):
            raise HTTPException(404, "No correction for that site.")
        return [f for f in fixes if f.get("site") != site]

    with _LOCK:
        cfg = _apply(change)
        meta = _meta()
        meta.pop(site, None)
        _save_meta(meta)
    audit(user, "category-correction-removed", site=site)
    return {"items": _items(cfg), "categories": categories(cfg)}


class Bulk(BaseModel):
    q: str = Field(max_length=100)              # part of a name, as in Look inside the lists
    from_category: str = Field(max_length=40)   # the list to take them from
    category: str = Field("", max_length=40)    # "" = no category
    note: str = Field("", max_length=200)


def _bulk_sites(q: str, src: str) -> tuple[list[str], int]:
    """The sites in list SRC whose names hold Q, less any a security list names too (moving those would unblock
    them): (sites, how many were left for that reason)."""
    from .lists import downloaded_lists, matching
    have = [x["category"] for x in downloaded_lists()]
    if src not in have:
        raise HTTPException(404, "That list is not downloaded.")
    if src in NEVER:
        raise HTTPException(422, "Sites in the security lists cannot be moved out of them.")
    sites = matching(q, src, BULK_MAX)
    if sites is None:
        raise HTTPException(422, f"More than {BULK_MAX:,} sites hold that: type more of the name.")
    guard = set()
    for c in have:
        if c in NEVER:
            guard.update(matching(q, c, 10**7) or [])
    keep = [s for s in sites if s not in guard]
    return keep, len(sites) - len(keep)


@router.post("/bulk")
def bulk(body: Bulk, user: str = Depends(admin_user)):
    """Every site in one list whose name holds Q into another category (or none), as one batch that can be
    removed together."""
    q, src, cat = _query(body.q), body.from_category.strip(), body.category.strip()
    if cat == src:
        raise HTTPException(422, "That is the list they are in now.")
    sites, guarded = _bulk_sites(q, src)
    batch = f"{int(time.time())}-{q}"
    added = []

    def change(fixes, cfg):
        if cat and cat not in categories(cfg):
            raise HTTPException(422, "Not one of this box's categories.")
        mine = set(sites)
        fixes = [f for f in fixes if f.get("site") not in mine]
        if len(fixes) + len(sites) > MAX:
            raise HTTPException(422, f"At most {MAX:,} corrections; this would make {len(fixes) + len(sites):,}.")
        added.extend(sites)
        return fixes + [{"site": s, "category": cat} for s in sites]

    if not sites:
        raise HTTPException(422, "Nothing to move" + (": every one is in a security list too." if guarded else "."))
    with _LOCK:
        cfg = _apply(change)
        meta, now = _meta(), int(time.time())
        for s in added:
            meta[s] = {"by": user, "t": now, "note": body.note.strip(), "batch": batch, "batch_q": q, "batch_from": src}
        _save_meta(meta)
    audit(user, "category-correction-bulk", q=q, source=src, category=cat or "(none)", sites=len(added), note=body.note.strip())
    return {"moved": len(added), "guarded": guarded, "batch": batch, "items": _items(cfg), "categories": categories(cfg)}


@router.delete("/batch/{batch}")
def remove_batch(batch: str, user: str = Depends(admin_user)):
    """Undo a move-all: every correction it made."""
    meta = _meta()
    sites = {s for s, m in meta.items() if isinstance(m, dict) and m.get("batch") == batch}
    if not sites:
        raise HTTPException(404, "No such batch.")

    def change(fixes, cfg):
        return [f for f in fixes if f.get("site") not in sites]

    with _LOCK:
        cfg = _apply(change)
        meta = _meta()
        for s in sites:
            meta.pop(s, None)
        _save_meta(meta)
    audit(user, "category-correction-bulk-removed", batch=batch, sites=len(sites))
    return {"removed": len(sites), "items": _items(cfg), "categories": categories(cfg)}
