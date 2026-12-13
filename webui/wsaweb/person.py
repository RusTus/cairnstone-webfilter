"""One person's web use, for their manager (Usage for a person page): the sites they used most and in how many hours,
by category, what was blocked, by day, and the devices they used. Each view needs a reason, and is written to the Admin
log with it (who looked, at whom, for how long, why): looking at one person is not routine.

Time is counted in hours with activity (the history is kept by the hour): "3 h" means some use in three different
hours, not three hours of use. The page says so.
"""
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .auth import audit, current_user

router = APIRouter(prefix="/api/person")
REASON_MIN = 10


@router.get("/people")
def people(days: int = Query(90, ge=1, le=3660), q: str = Query("", max_length=100), user: str = Depends(current_user)):
    """The signed-in people the history knows (names only), for the person picker."""
    from . import history
    since = int(time.time()) - days * 86400
    from .worktime import norm_user
    with history._LOCK:
        db = history.connect()
        try:
            rows = db.execute("SELECT user, MAX(hour), SUM(lookups) FROM hourly WHERE hour >= ? AND user != '' AND user LIKE ? "
                              "GROUP BY user ORDER BY MAX(hour) DESC LIMIT 2000",
                              (since - since % 3600, f"%{q}%")).fetchall()
        finally:
            db.close()
    # one entry per person: DOMAIN\\name, dns.domain\\name and name@domain are the same person (shown by the form
    # seen most)
    best: dict[str, list] = {}
    for u, last, n in rows:
        k = norm_user(u)
        b = best.get(k)
        if not b:
            best[k] = [u, last, n or 0]
        else:
            if (n or 0) > b[2]:
                b[0], b[2] = u, n or 0
            b[1] = max(b[1], last)
    return {"people": [{"user": b[0], "last": b[1]} for b in sorted(best.values(), key=lambda b: -b[1])]}


def names_of(db, person: str) -> list[str]:
    """Every form of a person's name in the history (DOMAIN\\name, dns.domain\\name, name@domain, name)."""
    from .worktime import norm_user
    me = norm_user(person)
    if not me:
        return [person]
    rows = db.execute("SELECT DISTINCT user FROM hourly WHERE user = ? OR user LIKE ? ESCAPE '!' OR user LIKE ? ESCAPE '!'",
                      (me, "%\\" + _like(me), _like(me) + "@%")).fetchall()
    out = sorted({r[0] for r in rows if norm_user(r[0]) == me} | {person})
    return out


def _like(s: str) -> str:
    return s.replace("!", "!!").replace("%", "!%").replace("_", "!_")


def usage(db, person: str, since: int, until: int, top: int = 25) -> dict:
    names = names_of(db, person)
    where = f"user IN ({','.join('?' * len(names))}) AND hour >= ? AND hour < ?"
    args = [*names, since - since % 3600, until]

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


# ---- one day to the second (the agent's timeline) ----
MAX_SEGMENTS = 5000


def _from_records(records: list[dict], me: str, d0: int, d1: int) -> list[dict]:
    """A day drawn from the minute records (agents before the timeline): each minute's programs one after another."""
    from .worktime import norm_user
    out, at = [], {}
    for r in sorted((r for r in records if d0 <= r.get("t", 0) < d1 and norm_user(r.get("user", "")) == me),
                    key=lambda r: r["t"]):
        off = max(at.get(r["t"], r["t"]), r["t"])
        for st, n in (("a", r.get("active", 0)), ("i", r.get("idle", 0)), ("l", r.get("locked", 0))):
            n = int(n or 0)
            if n > 0:
                g = {"s": off, "e": min(off + n, r["t"] + 60), "st": st, "ip": r.get("ip", "")}
                if st != "l":
                    g.update(app=r.get("app") or "unknown", title=r.get("title") or "", browser=bool(r.get("browser")))
                out.append(g)
                off = g["e"]
        at[r["t"]] = off
    return out


COUNTS = ("keys", "clicks", "scrolls", "moves")


def _kept_wins(segs: list[dict]) -> list[dict]:
    """A stretch kept looking used (a jiggler) reaches back over minutes the agent had already sent as at the
    keyboard: there, it wins. Sorted by start in, and out."""
    kept = [(g["s"], g["e"]) for g in segs if g.get("kept")]
    if not kept:
        return segs
    out = []
    for g in segs:
        parts = [(g["s"], g["e"])]
        if not g.get("kept"):
            for ks, ke in kept:
                parts = [p for a, b in parts for p in ((a, min(b, ks)), (max(a, ke), b)) if p[1] > p[0]]
        for i, (a, b) in enumerate(parts):
            x = dict(g, s=a, e=b)
            if i:   # the counts stay with the first piece
                for k in COUNTS:
                    x.pop(k, None)
            out.append(x)
    out.sort(key=lambda g: g["s"])
    return out


def timeline(person: str, day: int, group: str = "", segments: list[dict] | None = None,
             records: list[dict] | None = None, events: list[dict] | None = None) -> dict:
    """One person's day: what was in front, when, to the second, each stretch counted as work / neutral / not work by
    the group's settings (a browser stretch by the page the extension saw), plus idle and locked."""
    from . import agent, appcat, extension, history, worktime
    from .devices import site_of
    tz = time.localtime(day).tm_gmtoff
    d0 = ((int(day) + tz) // 86400) * 86400 - tz
    d1 = d0 + 86400
    me = worktime.norm_user(person)
    segs = [g for g in (segments if segments is not None else agent._tail(agent.TIMELINE))
            if g.get("e", 0) > d0 and g.get("s", 0) < d1 and worktime.norm_user(g.get("user", "")) == me]
    source = "seconds" if segs else ""
    if not segs:
        segs = _from_records(records if records is not None else agent._tail(), me, d0, d1)
        source = "minutes" if segs else ""
    segs.sort(key=lambda g: g["s"])
    segs = _kept_wins(segs)
    ips = sorted({g.get("ip", "") for g in segs if g.get("ip")})
    group = group or worktime.group_of(ips)
    st = worktime.settings(group)
    cat = appcat.table()
    # the pages the extension saw in front (start, end, host), for the browser stretches
    pages = []
    ipset = set(ips)
    for e in events if events is not None else extension._tail():
        if e.get("k") != "active" or not d0 - 3600 <= e.get("t", 0) < d1:
            continue
        said = e.get("user")
        if (worktime.norm_user(said) != me) if said else (e.get("ip") not in ipset):
            continue
        h = extension.host_of(e.get("url", ""))
        if h and int(e.get("secs", 0) or 0) > 0:
            pages.append((int(e["t"]), int(e["t"]) + int(e["secs"]), h))
    pages.sort()
    cats: dict[str, str] = {}
    sites = sorted({site_of(h) for _, _, h in pages})
    if sites:
        with history._LOCK:
            db = history.connect()
            try:
                for i in range(0, len(sites), 500):
                    part = sites[i:i + 500]
                    cats.update(db.execute(f"SELECT site, MAX(category) FROM hourly WHERE site IN ({','.join('?' * len(part))}) "
                                           "AND category NOT IN ('', 'quic') GROUP BY site", part).fetchall())
            finally:
                db.close()

    def page_of(a: int, b: int) -> str:
        got: dict[str, int] = {}
        for s, e, h in pages:
            if s >= b:
                break
            n = min(b, e) - max(a, s)
            if n > 0:
                got[h] = got.get(h, 0) + n
        return max(got.items(), key=lambda kv: kv[1])[0] if got else ""

    out: list[dict] = []
    totals = {"work": 0, "neutral": 0, "not": 0, "idle": 0, "locked": 0}
    for g in segs:
        a, b = max(int(g["s"]), d0), min(int(g["e"]), d1)
        if b <= a:
            continue
        x = {"s": a, "e": b, "st": g["st"]}
        app = g.get("app") or ""
        if g["st"] == "l":
            x["mark"] = "locked"
        else:
            x["app"] = app
            if g.get("title"):
                x["title"] = g["title"]
            if g["st"] == "i":
                x["mark"] = "idle"
                if g.get("kept"):
                    x["kept"] = True
            elif g.get("browser") or cat.get(app) == "browser":
                h = page_of(a, b)
                if h:
                    x["site"] = h
                    x["mark"] = worktime.mark_of(h, cats.get(site_of(h), ""), st)[0]
                else:
                    x["mark"] = "neutral"
            else:
                x["mark"] = worktime.app_mark_of(app, cat.get(app, ""), st)[0]
        for k in COUNTS:
            if g.get(k):
                x[k] = int(g[k])
        p = out[-1] if out else None
        if p and a - p["e"] <= 2 and all(p.get(k) == x.get(k) for k in ("st", "app", "title", "site", "mark", "kept")):
            p["e"] = max(p["e"], b)
            for k in COUNTS:
                if x.get(k):
                    p[k] = p.get(k, 0) + x[k]
        else:
            out.append(x)
    counts = dict.fromkeys(COUNTS, 0)
    totals["kept"] = 0
    for x in out:
        totals[x["mark"]] += x["e"] - x["s"]
        if x.get("kept"):
            totals["kept"] += x["e"] - x["s"]
        for k in COUNTS:
            counts[k] += x.get(k, 0)
    return {"person": person, "day": d0, "group": group, "source": source, "secs": totals,
            "input": counts if any(counts.values()) else None,
            "segments": out[-MAX_SEGMENTS:], "more": len(out) > MAX_SEGMENTS}


@router.get("/timeline")
def get_timeline(person: str = Query(..., min_length=1, max_length=260), day: int = Query(..., ge=0, le=1 << 40),
                 reason: str = Query("", max_length=300), group: str = Query("", max_length=100),
                 user: str = Depends(current_user)):
    reason = " ".join(reason.split())
    if len(reason) < REASON_MIN:
        raise HTTPException(422, "Say why you are looking (at least 10 characters): it goes in the Admin log.")
    out = timeline(person, day, group)
    audit(user, "person-timeline", person=person, day=out["day"], reason=reason)
    return out


SUMMARY_LINES = 900   # stretches sent for a day summary (the shortest left out first)


def day_text(t: dict) -> str:
    """One day (timeline()) as plain text for the Assistant: totals, then each stretch. Never screenshots."""
    def hm(x):
        return time.strftime("%H:%M:%S", time.localtime(x))

    def mins(n):
        return f"{n / 3600:.1f} h" if n >= 3600 else f"{round(n / 60)} min" if n >= 60 else f"{n} s"
    names = {"work": "Work", "neutral": "Neutral", "not": "Not work", "idle": "Idle", "locked": "Locked"}
    segs = t["segments"]
    left = 0
    if len(segs) > SUMMARY_LINES:
        keep = set(sorted(range(len(segs)), key=lambda i: segs[i]["e"] - segs[i]["s"], reverse=True)[:SUMMARY_LINES])
        left = len(segs) - len(keep)
        segs = [g for i, g in enumerate(segs) if i in keep]
    sec = t["secs"]
    out = [f"Person: {t['person']}. Policy group: {t['group']}. Day: {time.strftime('%A %Y-%m-%d', time.localtime(t['day']))}.",
           "Totals: " + ", ".join(f"{names[k]} {mins(sec.get(k, 0))}" for k in names) +
           (f", of the idle time kept awake {mins(sec['kept'])}" if sec.get("kept") else "") + "."]
    if t.get("input"):
        i = t["input"]
        out.append(f"Input over the day: {i['keys']} keys, {i['clicks']} clicks, {i['scrolls']} scrolls (counts only).")
    if t.get("source") == "minutes":
        out.append("(An older agent: drawn from minute reports, so times are rough.)")
    out.append("\nStretches (from - to, length, program, site, window title, counts as, input):")
    for g in segs:
        what = "Locked" if g["mark"] == "locked" else " | ".join(x for x in (g.get("app"), g.get("site"), g.get("title")) if x)
        mark = "Idle, kept awake" if g.get("kept") else names[g["mark"]]
        inp = ", ".join(f"{g[k]} {k}" for k in ("keys", "clicks", "scrolls") if g.get(k))
        out.append(f"{hm(g['s'])} - {hm(g['e'])} ({mins(g['e'] - g['s'])}) {what} [{mark}]" + (f" ({inp})" if inp else ""))
    if left:
        out.append(f"(and {left} shorter stretches left out)")
    return "\n".join(out)


class SummaryIn(BaseModel):
    person: str = Field(min_length=1, max_length=260)
    day: int = Field(ge=0, le=1 << 40)
    reason: str = Field("", max_length=300)
    group: str = Field("", max_length=100)


@router.post("/summary")
def post_summary(body: SummaryIn, user: str = Depends(current_user)):
    """A written summary of one person's day by the Assistant (its model is the box's setting), from the day's
    stretches and window titles; never the screenshots. Polled at /api/assistant/jobs/{id}."""
    from . import assistant
    reason = " ".join(body.reason.split())
    if len(reason) < REASON_MIN:
        raise HTTPException(422, "Say why you are looking (at least 10 characters): it goes in the Admin log.")
    t = timeline(body.person, body.day, body.group)
    if not t["segments"]:
        raise HTTPException(404, "Nothing from the agent on that day.")
    day = time.strftime("%Y-%m-%d", time.localtime(t["day"]))
    job = assistant.summarize(day_text(t), user, {"person": body.person, "day": day, "reason": reason})
    audit(user, "person-summary", person=body.person, day=t["day"], reason=reason)
    return job
