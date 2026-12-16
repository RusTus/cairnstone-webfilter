"""History: activity kept for a long time, summed per hour, in an indexed SQLite file (Reports page).

The live pages read the logs (activity.py) and keep about the last day or two in memory. This keeps one row
per hour, device and site: lookups, blocks, warnings, continues and data, plus who was signed in (from the
domain controllers, users.py). That is small enough to keep a year: a busy office makes some thousands of
rows a day.

A thread reads new log lines every minute. Where it got to in each log is saved with the data, so a restart
neither loses nor counts anything twice.
"""
import csv
import io
import os
import sqlite3
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from .activity import BLOCKED, LOG_DIR, Tail
from .auth import STATE_DIR, current_user

DB = os.environ.get("WSA_HISTORY_DB", os.path.join(STATE_DIR, "history.db"))
EVERY = float(os.environ.get("WSA_HISTORY_EVERY", "60"))
DEFAULT_KEEP = 365

router = APIRouter(prefix="/api/history")
_LOCK = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS hourly (
  hour INTEGER NOT NULL, client TEXT NOT NULL, site TEXT NOT NULL, user TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL DEFAULT '', lookups INTEGER NOT NULL DEFAULT 0, blocks INTEGER NOT NULL DEFAULT 0,
  warns INTEGER NOT NULL DEFAULT 0, continues INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, client, site, user)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS hourly_client ON hourly (client, hour);
CREATE INDEX IF NOT EXISTS hourly_site ON hourly (site, hour);
CREATE INDEX IF NOT EXISTS hourly_user ON hourly (user, hour);
CREATE INDEX IF NOT EXISTS hourly_cat ON hourly (category, hour);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS searches (
  t INTEGER NOT NULL, client TEXT NOT NULL, user TEXT NOT NULL DEFAULT '', site TEXT NOT NULL,
  term TEXT NOT NULL, concern TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS searches_t ON searches (t);
CREATE INDEX IF NOT EXISTS searches_client ON searches (client, t);
CREATE INDEX IF NOT EXISTS searches_user ON searches (user, t);
CREATE TABLE IF NOT EXISTS apps_seen (
  hour INTEGER NOT NULL, client TEXT NOT NULL, grp TEXT NOT NULL DEFAULT '', app TEXT NOT NULL, how TEXT NOT NULL,
  conns INTEGER NOT NULL DEFAULT 0, blocks INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, client, grp, app, how)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS apps_seen_app ON apps_seen (app, hour);
"""


def connect() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    db = sqlite3.connect(DB, timeout=10, check_same_thread=False)
    db.executescript(SCHEMA)
    db.execute("PRAGMA journal_mode=WAL")
    if _meta(db, "error_categories_cleared") != "1":
        # older filters wrote a certificate error ("invalid peer certificate: ...") as the category: clear those
        # (a category is a list's name and never has a space); the site's own category comes back with its next visit
        with db:
            db.execute("UPDATE hourly SET category='' WHERE category LIKE '% %'")
            db.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('error_categories_cleared', '1')")
    return db


def fix_block_categories(db, log_dir: str = LOG_DIR) -> int:
    """Once: rows written before a row's category followed its blocks took the hour's last category, so a site's
    blocks could be counted under a category nothing was blocked for (microsoft.com's blocks as app:m365, which is
    only monitored). Puts right the hours the logs on disk still hold (today and yesterday); returns rows changed."""
    if _meta(db, "block_categories_fixed") == "1":
        return 0
    from .activity import parse_line
    from . import users
    from .devices import site_of
    binds = users.bindings()
    cat: dict[tuple, str] = {}
    for name, kind in (("dns.jsonl", "dns"), ("flows.jsonl", "conn")):
        for path in (os.path.join(log_dir, name + ".1"), os.path.join(log_dir, name)):
            try:
                f = open(path, "rb")
            except OSError:
                continue
            with f:
                for raw in f:
                    if b'"block"' not in raw and b'"audit"' not in raw and b'"warn"' not in raw:   # (quick skip)
                        continue
                    e = parse_line(kind, raw.decode("utf-8", "replace"))
                    if not e or e.action not in BLOCKED or not e.category or e.category == "quic":
                        continue
                    site = site_of(e.site) if e.site and e.site != "?" else (e.server or "?")
                    cat[(e.t - e.t % 3600, e.client, site, _who(binds, e.client, e.t))] = e.category
    n = 0
    with db:
        for (hour, client, site, user), c in cat.items():
            n += db.execute("UPDATE hourly SET category = ? WHERE hour = ? AND client = ? AND site = ? AND user = ? "
                            "AND category != ?", (c, hour, client, site, user, c)).rowcount
        db.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('block_categories_fixed', '1')")
    return n


def _meta(db, k: str, default: str = "") -> str:
    r = db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return r[0] if r else default


def keep_days(db) -> int:
    try:
        return int(_meta(db, "keep_days", str(DEFAULT_KEEP)))
    except ValueError:
        return DEFAULT_KEEP


def _who(binds: dict, ip: str, t: int) -> str:
    """Who was at an address at time t: the VPN user for a tunnel address (vpnusers.py), else from the logons."""
    from . import vpnusers
    if vpnusers.is_vpn(ip):
        return vpnusers.user_at(ip, t) or ""
    return _user_then(binds.get(ip), t)


def _user_then(b: dict | None, t: int) -> str:
    """Who was signed in at an address at time t (from the newest logon and the one before it)."""
    from .users import USER_TTL
    if not b:
        return ""
    for x in (b, b.get("before")):
        if x and x["t"] <= t <= x["t"] + USER_TTL and (not x.get("until") or t < x["until"]):
            return f"{x['domain']}\\{x['user']}" if x.get("domain") else x["user"]
    return ""


class Ingest:
    """Reads new log lines and adds them to the hourly table."""

    def __init__(self, log_dir: str = LOG_DIR):
        self.tails = [Tail(os.path.join(log_dir, "dns.jsonl"), "dns"),
                      Tail(os.path.join(log_dir, "flows.jsonl"), "conn")]
        self.loaded = False

    def _load_pos(self, db):
        for t in self.tails:
            v = _meta(db, "pos:" + t.kind)
            if v:
                ino, pos = v.split(":")
                t.inode, t.pos = int(ino), int(pos)
            else:
                t.inode, t.pos = -1, 0  # never read: start at the beginning of the current file
        self.loaded = True

    def run_once(self, db) -> int:
        from . import users
        from .devices import site_of
        if not self.loaded:
            self._load_pos(db)
        events = []
        for t in self.tails:
            if t.inode == -1:
                try:
                    t.inode = os.stat(t.path).st_ino
                except OSError:
                    continue
            events.extend(t.read_new(limit=32 * 1024 * 1024))  # a big backlog is read over several rounds
        from . import searches
        binds = users.bindings()
        rows: dict[tuple, list] = {}
        found = []
        seen: dict[tuple, list] = {}
        for e in events:
            if e.app and e.kind in ("dns", "conn"):
                a = seen.setdefault((e.t - e.t % 3600, e.client, e.group or "", e.app, e.how or "name"), [0, 0])
                a[0] += 1
                a[1] += e.action in BLOCKED
            if e.search:
                found.append((e.t, e.client, _who(binds, e.client, e.t), e.site, e.search,
                              searches.concern(e.search) or ""))
            hour = e.t - e.t % 3600
            site = site_of(e.site) if e.site and e.site != "?" else (e.server or "?")
            key = (hour, e.client, site, _who(binds, e.client, e.t))
            r = rows.setdefault(key, ["", 0, 0, 0, 0, 0])
            stopped = e.action in BLOCKED and e.category != "quic"
            # the row's category: what its blocks and warnings were for (one hour can hold a site's allowed or
            # monitored names under another category: microsoft.com's app:m365 beside a blocked ads name), else the
            # last one seen
            if e.category and e.category not in ("quic",) and (stopped or not (r[2] or r[3])):
                r[0] = e.category
            if e.kind == "dns" and e.action != "continue":
                r[1] += 1
            if e.action in BLOCKED and e.action != "warn" and e.category != "quic":  # (QUIC: turned off so browsers use
                r[2] += 1                                                          # HTTPS, nothing kept from anyone)
            if e.action == "warn":
                r[3] += 1
            if e.action == "continue":
                r[4] += 1
            if e.kind == "end":
                r[5] += e.bytes_up + e.bytes_down
        with db:
            db.executemany(
                "INSERT INTO hourly (hour, client, site, user, category, lookups, blocks, warns, continues, bytes) "
                "VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT (hour, client, site, user) DO UPDATE SET "
                "category = CASE WHEN excluded.category = '' THEN category "
                "WHEN excluded.blocks + excluded.warns > 0 OR blocks + warns = 0 THEN excluded.category "
                "ELSE category END, "
                "lookups = lookups + excluded.lookups, blocks = blocks + excluded.blocks, "
                "warns = warns + excluded.warns, continues = continues + excluded.continues, "
                "bytes = bytes + excluded.bytes",
                [(*k, *v) for k, v in rows.items()])
            # the same words from the same device within a minute are one search
            kept, last = [], {}
            for f in sorted(found):
                k = (f[1], searches._norm(f[4]))
                if k not in last or f[0] - last[k] > searches.REPEAT_SECS:
                    kept.append(f)
                last[k] = f[0]
            found = kept
            # searches the browser extension reported (one also seen by HTTPS inspection counts once)
            from . import extension
            got, mark = extension.new_searches(_meta(db, "pos:pages"))
            have = {(c, searches._norm(w)): t for t, c, _u, _s, w, _c in found}
            if got:  # and those already kept in an earlier round (the browser reports up to a minute later)
                for t, c, w in db.execute("SELECT t, client, term FROM searches WHERE t >= ?",
                                          (min(b["t"] for b in got) - 120,)):
                    have.setdefault((c, searches._norm(w)), t)
            for b in got:
                t = have.get((b["client"], searches._norm(b["search"])))
                if t is None or abs(t - b["t"]) > 120:
                    found.append((b["t"], b["client"], _who(binds, b["client"], b["t"]) or b["user"], b["site"], b["search"],
                                  searches.concern(b["search"]) or ""))
            db.execute("INSERT OR REPLACE INTO meta VALUES ('pos:pages', ?)", (mark,))
            db.executemany("INSERT INTO searches (t, client, user, site, term, concern) VALUES (?,?,?,?,?,?)", found)
            db.executemany(
                "INSERT INTO apps_seen (hour, client, grp, app, how, conns, blocks) VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT (hour, client, grp, app, how) DO UPDATE SET conns = conns + excluded.conns, "
                "blocks = blocks + excluded.blocks", [(*k, *v) for k, v in seen.items()])
            for t in self.tails:
                if t.inode not in (None, -1):
                    db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", ("pos:" + t.kind, f"{t.inode}:{t.pos}"))
            now = int(time.time())
            if int(_meta(db, "pruned", "0")) < now - 86400:
                db.execute("DELETE FROM hourly WHERE hour < ?", (now - keep_days(db) * 86400,))
                db.execute("DELETE FROM searches WHERE t < ?", (now - keep_days(db) * 86400,))
                db.execute("DELETE FROM apps_seen WHERE hour < ?", (now - keep_days(db) * 86400,))
                db.execute("INSERT OR REPLACE INTO meta VALUES ('pruned', ?)", (str(now),))
        return len(events)


_started = False


def start() -> None:
    """The background reader (once per process)."""
    global _started
    if _started or EVERY <= 0:
        return
    _started = True

    def loop():
        db = None
        while True:
            try:
                db = db or connect()
                with _LOCK:
                    if (n := fix_block_categories(db)):
                        print(f"history: {n} hours' blocked category put right", flush=True)
                    _ingest.run_once(db)
            except Exception as e:  # never let the web UI die for this
                print(f"history: {e}", flush=True)
                db = None
            time.sleep(EVERY)
    threading.Thread(target=loop, daemon=True, name="history").start()


# ---- reports ----
def _where(since: int, until: int, client: str, user: str, site: str, category: str, only: str):
    w, a = ["hour >= ?", "hour < ?"], [since - since % 3600, until]
    for col, v in (("client", client), ("user", user), ("category", category)):
        if v:
            w.append(f"{col} = ?")
            a.append(v)
    if site:
        w.append("(site = ? OR site LIKE ?)")
        a += [site.lower(), "%." + site.lower()]
    if only == "blocked":
        w.append("(blocks > 0 OR warns > 0)")
    elif only == "continued":
        w.append("continues > 0")
    return " AND ".join(w), a


def report(db, since: int, until: int, client="", user="", site="", category="", only="", top=15) -> dict:
    where, args = _where(since, until, client, user, site, category, only)
    tot = db.execute(f"SELECT COALESCE(SUM(lookups),0), COALESCE(SUM(blocks),0), COALESCE(SUM(warns),0), "
                     f"COALESCE(SUM(continues),0), COALESCE(SUM(bytes),0), COUNT(DISTINCT client), "
                     f"COUNT(DISTINCT site) FROM hourly WHERE {where}", args).fetchone()
    span = until - since
    step = 3600 if span <= 3 * 86400 else 86400
    tz = time.localtime().tm_gmtoff
    series = db.execute(f"SELECT ((hour + ?) / ?) * ? - ? AS b, SUM(lookups), SUM(blocks + warns), SUM(bytes) "
                        f"FROM hourly WHERE {where} GROUP BY b ORDER BY b", [tz, step, step, tz, *args]).fetchall()

    def top_by(col, order="SUM(lookups)"):
        return [{"key": r[0], "lookups": r[1], "blocks": r[2], "continues": r[3], "bytes": r[4], "category": r[5]}
                for r in db.execute(f"SELECT {col}, SUM(lookups), SUM(blocks + warns), SUM(continues), SUM(bytes), "
                                    f"MAX(category) FROM hourly WHERE {where} AND {col} != '' GROUP BY {col} "
                                    f"ORDER BY {order} DESC LIMIT ?", [*args, top])]
    sw, sa = ["t >= ?", "t < ?"], [since, until]
    for col, v in (("client", client), ("user", user)):
        if v:
            sw.append(f"{col} = ?")
            sa.append(v)
    swhere = " AND ".join(sw)
    from . import searches as srch
    search_top = [{"key": r[0], "count": r[1], "devices": r[2]} for r in db.execute(
        f"SELECT lower(term), COUNT(*), COUNT(DISTINCT client) FROM searches WHERE {swhere} GROUP BY lower(term) "
        f"ORDER BY COUNT(*) DESC LIMIT ?", [*sa, top])]
    worrying = [{"t": r[0], "client": r[1], "user": r[2], "site": r[3], "search": r[4], "concern": r[5],
                 "concern_label": srch.label(r[5])} for r in db.execute(
        f"SELECT t, client, user, site, term, concern FROM searches WHERE {swhere} AND concern != '' "
        f"ORDER BY t DESC LIMIT 100", sa)]
    n_searches = db.execute(f"SELECT COUNT(*) FROM searches WHERE {swhere}", sa).fetchone()[0]
    first = db.execute("SELECT MIN(hour) FROM hourly").fetchone()[0]
    return {
        "since": since, "until": until, "step": step, "first": first, "keep_days": keep_days(db),
        "totals": {"lookups": tot[0], "blocks": tot[1], "warns": tot[2], "continues": tot[3], "bytes": tot[4],
                   "devices": tot[5], "sites": tot[6]},
        "series": [{"t": r[0], "lookups": r[1], "blocks": r[2], "bytes": r[3]} for r in series],
        "sites": top_by("site"), "blocked_sites": top_by("site", "SUM(blocks + warns)"),
        "data_sites": top_by("site", "SUM(bytes)"),
        "devices": top_by("client"), "users": top_by("user"),
        "categories": [{"key": r[0], "blocks": r[1], "lookups": r[2]} for r in db.execute(
            f"SELECT category, SUM(blocks + warns), SUM(lookups) FROM hourly WHERE {where} AND category != '' "
            f"GROUP BY category ORDER BY SUM(blocks + warns) DESC, SUM(lookups) DESC LIMIT ?", [*args, top])],
        "searches": {"count": n_searches, "top": search_top, "worrying": worrying},
    }


def _range(days: int, since: int, until: int) -> tuple[int, int]:
    now = int(time.time())
    if since:
        return since, until or now
    return now - days * 86400, now


@router.get("")
def get_report(days: int = Query(7, ge=1, le=3660), since: int = Query(0, ge=0), until: int = Query(0, ge=0),
               client: str = Query("", max_length=64), user: str = Query("", max_length=260),
               site: str = Query("", max_length=253), category: str = Query("", max_length=40),
               only: str = Query("", pattern="^(|blocked|continued)$"), u: str = Depends(current_user)):
    s, t = _range(days, since, until)
    if t <= s:
        raise HTTPException(422, "The end is before the start.")
    with _LOCK:
        db = connect()
        try:
            out = report(db, s, t, client, user, site, category, only)
        finally:
            db.close()
    from .devices import Ident
    ident = Ident()
    for d in out["devices"]:
        d["name"] = ident.admin_name(d["key"]) or ident.auto_name(d["key"])
    for w in out["searches"]["worrying"]:
        w["name"] = ident.admin_name(w["client"]) or ident.auto_name(w["client"])
    return out


@router.get("/csv")
def get_csv(days: int = Query(7, ge=1, le=3660), since: int = Query(0, ge=0), until: int = Query(0, ge=0),
            client: str = Query("", max_length=64), user: str = Query("", max_length=260),
            site: str = Query("", max_length=253), category: str = Query("", max_length=40),
            only: str = Query("", pattern="^(|blocked|continued)$"), u: str = Depends(current_user)):
    """Every matching hourly row (at most 200,000), for a spreadsheet."""
    s, t = _range(days, since, until)
    where, args = _where(s, t, client, user, site, category, only)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["hour", "device", "user", "site", "category", "lookups", "blocked", "warned", "continued", "bytes"])
    with _LOCK:
        db = connect()
        try:
            for r in db.execute(f"SELECT hour, client, user, site, category, lookups, blocks, warns, continues, bytes "
                                f"FROM hourly WHERE {where} ORDER BY hour, client LIMIT 200000", args):
                # a cell starting with = + - @ would be a formula in a spreadsheet
                w.writerow([time.strftime("%Y-%m-%d %H:00", time.localtime(r[0]))] +
                           [("'" + x if isinstance(x, str) and x and x[0] in "=+-@\t\r" else x) for x in r[1:]])
        finally:
            db.close()
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="activity-report.csv"'})


class Keep(BaseModel):
    days: int = Field(ge=7, le=3650)


@router.put("/keep")
def set_keep(body: Keep, u: str = Depends(current_user)):
    with _LOCK:
        db = connect()
        try:
            with db:
                db.execute("INSERT OR REPLACE INTO meta VALUES ('keep_days', ?)", (str(body.days),))
                db.execute("INSERT OR REPLACE INTO meta VALUES ('pruned', '0')")
        finally:
            db.close()
    return {"keep_days": body.days}


@router.post("/refresh")
def refresh(u: str = Depends(current_user)):
    """Read new log lines now (the background reader does this every minute)."""
    with _LOCK:
        db = connect()
        try:
            n = _ingest.run_once(db)
        finally:
            db.close()
    return {"read": n}


_ingest = Ingest()
