"""Agents page: every PC with the agent at a glance, for managers and IT.

From the agent's minute records (apps.jsonl), its timeline (kept-awake idle) and the browser extension's pages:
  - each PC's time at the keyboard as Work / Neutral / Not work, counted by the settings of the policy group the
    PC is filtered with (the same rules as Usage for a person: worktime.py), ranked by the share of work;
  - the programs used most across all PCs, and the not-work programs and sites that take the most time;
  - when the PCs are busy (by hour of day), the usual first and last activity per PC, idle and locked time,
    time kept looking used by a jiggler;
  - agent health: reporting, silent, turned off, behind on version, Mac without Screen Recording.

A PC is ranked only with at least an hour at the keyboard in the period: a few minutes say nothing. The ranking is
by PC, not by person (a shared PC mixes people). Each view needs a reason and goes in the Admin log, as Usage for a
person does: comparing staff is not routine.
"""
import statistics
import time

from fastapi import APIRouter, Depends, HTTPException, Query

from .auth import audit, current_user

router = APIRouter(prefix="/api/agentdash")
REASON_MIN = 10
RANK_MIN = 3600          # seconds at the keyboard before a PC is ranked
TOP = 15


def _local_day(t: float, tz: int) -> int:
    return ((int(t) + tz) // 86400) * 86400 - tz


def build(since: int, until: int, records: list[dict], segments: list[dict], events: list[dict],
          pcs: list[dict], site_cats, groups_of: dict[str, str], group_names: list[str]) -> dict:
    """The dashboard from the raw records (kept apart from the files for the tests). site_cats(sites) -> {site:
    category}; groups_of: address -> policy group."""
    from . import appcat, extension, worktime
    from .devices import site_of
    tz = time.localtime(until).tm_gmtoff
    cat = appcat.table()
    info = {p["id"]: p for p in pcs}
    by: dict[str, dict] = {}
    hours = [0] * 24
    fleet_day: dict[int, dict[str, int]] = {}

    def pc(pid: str, r: dict) -> dict:
        x = by.get(pid)
        if x is None:
            x = by[pid] = {"id": pid, "ip": r.get("ip", ""), "computer": r.get("computer", ""), "t": 0,
                           "active": 0, "idle": 0, "locked": 0, "users": {}, "apps": {}, "browser_day": {},
                           "web_day": {}, "spans": {}, "secs": {m: 0 for m in worktime.MARKS}, "kept": 0,
                           "keys": 0, "day_marks": {}}
        if r.get("t", 0) >= x["t"]:   # the newest address and name
            x["t"], x["ip"] = r.get("t", 0), r.get("ip", "") or x["ip"]
            x["computer"] = r.get("computer", "") or x["computer"]
        return x

    for r in records:
        t = r.get("t", 0)
        if not since <= t < until or not r.get("pc"):
            continue
        x = pc(r["pc"], r)
        act = int(r.get("active", 0) or 0)
        x["active"] += act
        x["idle"] += int(r.get("idle", 0) or 0)
        x["locked"] += int(r.get("locked", 0) or 0)
        if act <= 0:
            continue
        if r.get("user"):
            x["users"][r["user"]] = x["users"].get(r["user"], 0) + act
        d = _local_day(t, tz)
        sp = x["spans"].setdefault(d, [t, t])
        sp[0], sp[1] = min(sp[0], t), max(sp[1], t + 60)
        hours[((int(t) + tz) // 3600) % 24] += act
        a = r.get("app") or ""
        if not a:
            continue
        if r.get("browser") or cat.get(a) == "browser":
            x["browser_day"][d] = x["browser_day"].get(d, 0) + act
            x["apps"].setdefault(a, [0, True])[0] += act
            continue
        x["apps"].setdefault(a, [0, False])[0] += act

    # each PC's policy group (by its newest address) and settings
    stc: dict[str, dict] = {}
    for x in by.values():
        g = groups_of.get(x["ip"]) if groups_of.get(x["ip"]) in group_names else (group_names[0] if group_names else "")
        x["group"] = g
        if g not in stc:
            stc[g] = worktime.settings(g)

    # pages from the extension, credited to the PC on that address
    by_ip = {}
    for x in by.values():
        by_ip.setdefault(x["ip"], x)
    pages: list[tuple[dict, int, str, int]] = []
    for e in events:
        if e.get("k") != "active" or not since <= e.get("t", 0) < until:
            continue
        x = by_ip.get(e.get("ip"))
        host = extension.host_of(e.get("url", ""))
        secs = int(e.get("secs", 0) or 0)
        if x is None or not host or secs <= 0:
            continue
        pages.append((x, e["t"], host, secs))
    cats = site_cats(sorted({site_of(h) for _, _, h, _ in pages}))

    def add(x: dict, d: int, mark: str, secs: int) -> None:
        x["secs"][mark] += secs
        dm = x["day_marks"].setdefault(d, {m: 0 for m in worktime.MARKS})
        dm[mark] += secs

    not_sites: dict[str, list] = {}
    for x, t, host, secs in pages:
        d = _local_day(t, tz)
        c = cats.get(site_of(host), "")
        mark = worktime.mark_of(host, c, stc[x["group"]])[0]
        add(x, d, mark, secs)
        x["web_day"][d] = x["web_day"].get(d, 0) + secs
        if mark == "not":
            n = not_sites.setdefault(site_of(host), [0, set(), c])
            n[0] += secs
            n[1].add(x["id"])

    # programs (not browsers) by their mark; browser time with no page reported is Neutral
    app_all: dict[str, dict] = {}
    not_apps: dict[str, list] = {}
    for r in records:
        t = r.get("t", 0)
        if not since <= t < until or not r.get("pc"):
            continue
        a, act = r.get("app") or "", int(r.get("active", 0) or 0)
        if not a or act <= 0 or r.get("browser") or cat.get(a) == "browser":
            continue
        x = by[r["pc"]]
        mark = worktime.app_mark_of(a, cat.get(a, ""), stc[x["group"]])[0]
        add(x, _local_day(t, tz), mark, act)
        if mark == "not":
            n = not_apps.setdefault(a, [0, set()])
            n[0] += act
            n[1].add(x["id"])
    for x in by.values():
        for d, secs in x["browser_day"].items():
            extra = secs - x["web_day"].get(d, 0)
            if extra > 0:
                add(x, d, "neutral", extra)
        for d, dm in x["day_marks"].items():
            f = fleet_day.setdefault(d, {m: 0 for m in worktime.MARKS})
            for m in worktime.MARKS:
                f[m] += dm[m]
        for a, (secs, br) in x["apps"].items():
            y = app_all.setdefault(a, {"app": a, "secs": 0, "pcs": 0, "browser": br, "category": cat.get(a) or None,
                                       "marks": {}})
            y["secs"] += secs
            y["pcs"] += 1
            m = "browser" if br else worktime.app_mark_of(a, cat.get(a, ""), stc[x["group"]])[0]
            y["marks"][m] = y["marks"].get(m, 0) + secs

    # time kept looking used while nobody was there (a jiggler), and key/click counts, from the timeline
    for g in segments:
        x = by.get(g.get("pc", ""))
        if x is None:
            continue
        a, b = max(g.get("s", 0), since), min(g.get("e", 0), until)
        if b <= a:
            continue
        if g.get("kept") and g.get("st") == "i":
            x["kept"] += int(b - a)
        x["keys"] += int(g.get("keys", 0) or 0) + int(g.get("clicks", 0) or 0)

    out_pcs = []
    for x in by.values():
        p = info.get(x["id"], {})
        total = sum(x["secs"].values())
        spans = list(x["spans"].items())
        starts = [s - d for d, (s, _) in spans]
        ends = [e - d for d, (_, e) in spans]
        apps = sorted(x["apps"].items(), key=lambda kv: -kv[1][0])
        out_pcs.append({
            "id": x["id"], "computer": p.get("computer") or x["computer"], "ip": p.get("ip") or x["ip"],
            "os": p.get("os", ""), "group": x["group"],
            "user": max(x["users"].items(), key=lambda kv: kv[1])[0] if x["users"] else "",
            "users": len(x["users"]), "active": x["active"], "idle": x["idle"], "locked": x["locked"],
            "secs": x["secs"], "total": total, "pct": round(100 * x["secs"]["work"] / total) if total else None,
            "ranked": x["active"] >= RANK_MIN and total > 0,
            "top": [{"app": a, "secs": s, "browser": br} for a, (s, br) in apps[:3]],
            "days": len(spans),
            "start": int(statistics.median(starts)) if starts else None,
            "end": int(statistics.median(ends)) if ends else None,
            "per_day": round(x["active"] / len(spans)) if spans else 0,
            "kept": x["kept"], "inputs_per_hour": round(x["keys"] * 3600 / x["active"]) if x["active"] and x["keys"] else None,
            "last": p.get("last"), "silent": p.get("silent", False), "off": p.get("off", False),
        })
    ranked = sorted((p for p in out_pcs if p["ranked"]), key=lambda p: (-p["pct"], -p["secs"]["work"]))
    for i, p in enumerate(ranked):
        p["rank"] = i + 1
    rest = sorted((p for p in out_pcs if not p["ranked"]), key=lambda p: -p["active"])

    fleet = {m: sum(p["secs"][m] for p in out_pcs) for m in worktime.MARKS}
    ftotal = sum(fleet.values())
    ndays = max(1, round((until - since) / 86400))
    apps_out = []
    for y in sorted(app_all.values(), key=lambda y: -y["secs"])[:TOP]:
        y["mark"] = max(y.pop("marks").items(), key=lambda kv: kv[1])[0]
        apps_out.append(y)
    now = until
    health = {"pcs": len(pcs), "reporting": sum(1 for p in pcs if not p.get("off") and p.get("last")
                                                 and now - p["last"] < 3600),
              "in_period": len(by), "silent": [p["computer"] or p["id"] for p in pcs if p.get("silent")],
              "off": [p["computer"] or p["id"] for p in pcs if p.get("off")],
              "behind": [p["computer"] or p["id"] for p in pcs if p.get("behind") and not p.get("off")],
              "screen_off": [p["computer"] or p["id"] for p in pcs if p.get("screen_off")]}
    return {
        "since": since, "until": until, "rank_min": RANK_MIN, "health": health,
        "totals": {"active": sum(p["active"] for p in out_pcs), "idle": sum(p["idle"] for p in out_pcs),
                   "locked": sum(p["locked"] for p in out_pcs), "kept": sum(p["kept"] for p in out_pcs),
                   "secs": fleet, "pct": round(100 * fleet["work"] / ftotal) if ftotal else None},
        "pcs": ranked + rest,
        "apps": apps_out,
        "not_apps": [{"app": a, "secs": s, "pcs": len(ids), "category": cat.get(a) or None}
                     for a, (s, ids) in sorted(not_apps.items(), key=lambda kv: -kv[1][0])[:10]],
        "not_sites": [{"site": s, "secs": v[0], "pcs": len(v[1]), "category": v[2] or None}
                      for s, v in sorted(not_sites.items(), key=lambda kv: -kv[1][0])[:10]],
        "hours": [round(h / ndays) for h in hours],
        "days": [{"t": d, **v} for d, v in sorted(fleet_day.items())],
    }


def _site_cats(sites: list[str]) -> dict[str, str]:
    from . import history
    out: dict[str, str] = {}
    if not sites:
        return out
    with history._LOCK:
        db = history.connect()
        try:
            for i in range(0, len(sites), 500):
                part = sites[i:i + 500]
                out.update(db.execute(f"SELECT site, MAX(category) FROM hourly WHERE site IN ({','.join('?' * len(part))}) "
                                      "AND category NOT IN ('', 'quic') GROUP BY site", part).fetchall())
        finally:
            db.close()
    return out


@router.get("")
def get_dashboard(days: int = Query(7, ge=1, le=30), reason: str = Query("", max_length=300),
                  user: str = Depends(current_user)):
    reason = " ".join(reason.split())
    if len(reason) < REASON_MIN:
        raise HTTPException(422, "Say why you are looking (at least 10 characters): it goes in the Admin log.")
    from . import agent, extension, worktime
    try:
        from .review import _groups_of_clients
        grp = _groups_of_clients()
    except Exception:   # noqa: BLE001 - then the first group
        grp = {}
    until = int(time.time())
    if days == 1:   # today, from local midnight
        since = _local_day(until, time.localtime(until).tm_gmtoff)
    else:
        since = until - days * 86400
    out = build(since, until, agent._tail(), agent._tail(agent.TIMELINE), extension._tail(), agent.pc_list(),
                _site_cats, grp, worktime._group_names())
    audit(user, "agent-dashboard", days=days, reason=reason)
    out["viewed_by"], out["reason"], out["enabled"] = user, reason, agent.settings()["enabled"]
    return out
