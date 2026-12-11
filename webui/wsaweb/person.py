"""One person's web use, for their manager (Usage for a person page): the sites they used most and in how many hours,
by category, what was blocked, by day, and the devices they used. Each view needs a reason, and is written to the Admin
log with it (who looked, at whom, for how long, why): looking at one person is not routine.

Time is counted in hours with activity (the history is kept by the hour): "3 h" means some use in three different
hours, not three hours of use. The page says so.
"""
import time

from fastapi import APIRouter, Depends, HTTPException, Query

from .auth import audit, current_user

router = APIRouter(prefix="/api/person")
REASON_MIN = 10


@router.get("/people")
def people(days: int = Query(90, ge=1, le=3660), q: str = Query("", max_length=100), user: str = Depends(current_user)):
    """The signed-in people the history knows (names only), for the person picker."""
    from . import history
    since = int(time.time()) - days * 86400
    with history._LOCK:
        db = history.connect()
        try:
            rows = db.execute("SELECT user, MAX(hour) FROM hourly WHERE hour >= ? AND user != '' AND user LIKE ? "
                              "GROUP BY user ORDER BY MAX(hour) DESC LIMIT 2000",
                              (since - since % 3600, f"%{q}%")).fetchall()
        finally:
            db.close()
    return {"people": [{"user": r[0], "last": r[1]} for r in rows]}


def usage(db, person: str, since: int, until: int, top: int = 25) -> dict:
    where, args = "user = ? AND hour >= ? AND hour < ?", [person, since - since % 3600, until]

    def rows(sql, *extra):
        return db.execute(sql.format(where=where), [*args, *extra]).fetchall()

    tot = rows("SELECT COALESCE(SUM(lookups),0), COALESCE(SUM(blocks + warns),0), COALESCE(SUM(bytes),0), "
               "COUNT(DISTINCT hour), COUNT(DISTINCT site), COUNT(DISTINCT client) FROM hourly WHERE {where}")[0]
    sites = [{"site": r[0], "hours": r[1], "lookups": r[2], "bytes": r[3], "category": r[4] or None, "blocks": r[5]}
             for r in rows("SELECT site, COUNT(DISTINCT hour), SUM(lookups), SUM(bytes), MAX(category), SUM(blocks + warns) "
                           "FROM hourly WHERE {where} AND lookups > blocks GROUP BY site "
                           "ORDER BY COUNT(DISTINCT hour) DESC, SUM(lookups) DESC LIMIT ?", top)]
    cats = [{"category": r[0] or "", "hours": r[1], "lookups": r[2]}
            for r in rows("SELECT category, COUNT(DISTINCT hour), SUM(lookups) FROM hourly WHERE {where} "
                          "AND lookups > blocks GROUP BY category ORDER BY COUNT(DISTINCT hour) DESC LIMIT 15")]
    blocked = [{"site": r[0], "attempts": r[1], "category": r[2] or None, "continued": r[3]}
               for r in rows("SELECT site, SUM(blocks + warns), MAX(category), SUM(continues) FROM hourly "
                             "WHERE {where} AND (blocks > 0 OR warns > 0) GROUP BY site "
                             "ORDER BY SUM(blocks + warns) DESC LIMIT ?", top)]
    tz = time.localtime().tm_gmtoff
    days = [{"t": r[0], "hours": r[1], "lookups": r[2], "blocks": r[3]}
            for r in db.execute(f"SELECT ((hour + ?) / 86400) * 86400 - ? AS d, COUNT(DISTINCT hour), SUM(lookups), "
                                f"SUM(blocks + warns) FROM hourly WHERE {where} GROUP BY d ORDER BY d",
                                [tz, tz, *args]).fetchall()]
    devices = [{"ip": r[0], "hours": r[1]} for r in rows(
        "SELECT client, COUNT(DISTINCT hour) FROM hourly WHERE {where} GROUP BY client ORDER BY 2 DESC LIMIT 10")]
    return {"user": person, "since": since, "until": until,
            "totals": {"lookups": tot[0], "blocks": tot[1], "bytes": tot[2], "hours": tot[3], "sites": tot[4],
                       "devices": tot[5]},
            "sites": sites, "categories": cats, "blocked": blocked, "days": days, "devices": devices}


@router.get("/usage")
def get_usage(person: str = Query(..., min_length=1, max_length=260), days: int = Query(7, ge=1, le=92),
              reason: str = Query("", max_length=300), group: str = Query("", max_length=100),
              user: str = Depends(current_user)):
    reason = " ".join(reason.split())
    if len(reason) < REASON_MIN:
        raise HTTPException(422, "Say why you are looking (at least 10 characters): it goes in the Admin log.")
    from . import history, worktime
    until = int(time.time())
    since = until - days * 86400
    with history._LOCK:
        db = history.connect()
        try:
            out = usage(db, person, since, until)
            ips = [d["ip"] for d in out["devices"]]
            out["work"] = worktime.split(db, person, ips, since, until, group or worktime.group_of(ips))
        finally:
            db.close()
    from .devices import Ident
    ident = Ident()
    for d in out["devices"]:
        d["name"] = ident.admin_name(d["ip"]) or ident.auto_name(d["ip"])
    audit(user, "person-usage", person=person, days=days, reason=reason)
    out["viewed_by"], out["reason"] = user, reason
    return out
