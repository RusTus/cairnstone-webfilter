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
MAX = 1000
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
