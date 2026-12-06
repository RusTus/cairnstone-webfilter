"""Allow for a while: a site goes on a group's Always allow list for an hour, until the end of today or for a week,
and comes off again by itself. Most unblock requests are for one job, so the allow lists do not keep growing.

Kept in STATE_DIR/allow-temp.json: [{group, site, until, user, t}]. A loop takes off what ran out (checked every
minute). Allowing the same site for good forgets the timer, so it stays. If an administrator took the site off the
list meanwhile, nothing happens when the time runs out.
"""
import datetime
import json
import os
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, current_user

router = APIRouter(prefix="/api/allow-temp")
FILE = os.path.join(STATE_DIR, "allow-temp.json")
_LOCK = threading.Lock()
EVERY = int(os.environ.get("WSA_TEMPALLOW_EVERY", "60"))
FOR = ("", "1h", "today", "week")  # "" = for good


def _load() -> list[dict]:
    try:
        with open(FILE) as f:
            d = json.load(f)
        return [x for x in d if isinstance(x, dict)] if isinstance(d, list) else []
    except (OSError, ValueError):
        return []


def _save(d: list[dict]) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".allow-temp-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, FILE)


def until_of(span: str, now: float | None = None) -> int:
    """When an allow for `span` ends (0 = for good)."""
    now = time.time() if now is None else now
    if span == "1h":
        return int(now + 3600)
    if span == "week":
        return int(now + 7 * 86400)
    if span == "today":
        t = datetime.datetime.fromtimestamp(now)
        end = datetime.datetime.combine(t.date() + datetime.timedelta(days=1), datetime.time())
        return int(end.timestamp())
    if span == "":
        return 0
    raise HTTPException(422, "For how long: 1h, today, week, or for good.")


def allow(group: str, site: str, span: str, user: str) -> dict:
    """Allows `site` for `group`, for good or for a while. Returns {site, until}."""
    from . import policy
    until = until_of(span)
    with policy._LOCK:
        cfg, _ = policy._read()
        g = next((x for x in cfg.get("group", []) if x.get("name") == group), None)
        had = g is not None and policy._domain(site) in g.get("allow", [])
    with _LOCK:
        d = _load()
        timed = any(x["group"] == group and x["site"] == policy._domain(site) for x in d)
    if until and had and not timed:
        return {"site": policy._domain(site), "until": 0, "already": True}  # allowed for good already: keep it so
    saved = policy.allow_site(group, site, user)
    with _LOCK:
        d = [x for x in _load() if not (x["group"] == group and x["site"] == saved)]
        if until:
            d.append({"group": group, "site": saved, "until": until, "user": user, "t": int(time.time())})
        _save(d)
    return {"site": saved, "until": until}


def expire(now: float | None = None) -> list[dict]:
    """Takes off every allow whose time ran out. Returns them."""
    from . import policy
    now = time.time() if now is None else now
    with _LOCK:
        d = _load()
        gone = [x for x in d if x.get("until", 0) <= now]
        if not gone:
            return []
        _save([x for x in d if x.get("until", 0) > now])
    for x in gone:
        try:
            policy.unallow_site(x["group"], x["site"], "time ran out")
        except Exception as e:  # noqa: BLE001 - the rest still come off
            print(f"tempallow: {x.get('site')}: {e}", flush=True)
    return gone


def for_group(group: str) -> list[dict]:
    return [x for x in _load() if x["group"] == group]


def _loop() -> None:
    while True:
        time.sleep(EVERY)
        try:
            expire()
        except Exception as e:  # noqa: BLE001
            print(f"tempallow: {e}", flush=True)


def start() -> None:
    if EVERY > 0:
        threading.Thread(target=_loop, daemon=True, name="tempallow").start()


@router.get("")
def get_all(user: str = Depends(current_user)):
    return {"items": sorted(_load(), key=lambda x: x["until"]), "time": int(time.time())}


class Change(BaseModel):
    group: str = Field(min_length=1, max_length=64)
    site: str = Field(min_length=1, max_length=253)
    action: str  # "end" (take it off now) or "keep" (keep it for good)


@router.post("")
def change(body: Change, user: str = Depends(admin_user)):
    from . import policy
    with _LOCK:
        d = _load()
        x = next((x for x in d if x["group"] == body.group and x["site"] == body.site), None)
        if x is None:
            raise HTTPException(404, "That site is not allowed for a while in that group.")
        if body.action not in ("end", "keep"):
            raise HTTPException(422, "End or keep.")
        _save([y for y in d if y is not x])
    if body.action == "end":
        policy.unallow_site(body.group, body.site, user)
    return {"ok": True}
