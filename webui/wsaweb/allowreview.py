"""Review the Always allow lists: entries nobody has used for a while (no lookups of the site in DAYS days, from the
long-term history) and entries for sites that are now in a security category (malware, phishing...). The admin
ticks what to take off. Nothing is removed by itself.
"""
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import admin_user, current_user

router = APIRouter(prefix="/api/allow-review")
DAYS = 90
SECURITY = ("malware", "phishing", "cryptojacking", "threats")


def _host(entry: str) -> str:
    return entry.split("/")[0].lower().rstrip(".")


def danger(entry: str) -> str | None:
    """The security category the entry (or a parent domain of it) is listed in now, if any."""
    from .explain import list_line
    parts = _host(entry).split(".")
    for i in range(len(parts) - 1):
        name = ".".join(parts[i:])
        for c in SECURITY:
            if list_line(c, name):
                return c
    return None


def review(group: dict, days: int = DAYS, now: int | None = None) -> list[dict]:
    from . import history, tempallow
    from .devices import site_of
    now = now or int(time.time())
    since = now - days * 86400
    entries = group.get("allow", [])
    sites = {e: site_of(_host(e)) for e in entries}
    with history._LOCK:
        db = history.connect()
        try:
            q = ",".join("?" * len(set(sites.values()))) or "''"
            rows = {r[0]: (r[1], r[2]) for r in db.execute(
                f"SELECT site, SUM(lookups), MAX(hour) FROM hourly WHERE hour >= ? AND site IN ({q}) GROUP BY site",
                [since, *set(sites.values())])} if sites else {}
        finally:
            db.close()
    timed = {x["site"]: x["until"] for x in tempallow.for_group(group["name"])}
    out = []
    for e in entries:
        n, last = rows.get(sites[e], (0, None))
        out.append({"entry": e, "lookups": n or 0, "last": last, "unused": not n, "danger": danger(e),
                    "until": timed.get(e)})
    return out


@router.get("")
def get_review(group: str, user: str = Depends(current_user)):
    from . import history, policy
    g = next((x for x in policy.get_policy("")["groups"] if x["name"] == group), None)
    if g is None:
        raise HTTPException(404, "No such policy group.")
    with history._LOCK:
        db = history.connect()
        try:
            first = db.execute("SELECT MIN(hour) FROM hourly").fetchone()[0]
        finally:
            db.close()
    days_known = int((time.time() - first) / 86400) if first else 0
    return {"group": group, "days": DAYS, "history_days": days_known, "entries": review(g)}


class Remove(BaseModel):
    group: str = Field(min_length=1, max_length=64)
    entries: list[str] = Field(min_length=1, max_length=5000)


@router.post("/remove")
def remove(body: Remove, user: str = Depends(admin_user)):
    from . import policy
    n = policy.unallow_sites(body.group, body.entries, user)
    if not n:
        raise HTTPException(404, "None of those are on that group's Always allow list.")
    return {"removed": n}
