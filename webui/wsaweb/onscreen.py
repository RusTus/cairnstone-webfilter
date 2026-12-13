"""Screenshots by what is on screen: the box asks a PC's agent (in the answer to its minute report) for a screenshot
when, by the group's settings,
  - a person has a Not work program or site in front for the first time that day ("first-not"),
  - a Not work one has stayed in front for the set minutes, and again each time as long again ("long-stay"),
  - a window title holds a watched word (the Search terms list) ("word").
Each is off unless turned on per policy group, and only where screenshots are on. The agent takes it only while the
same program is still in front, and the box keeps it only when the usual exclusions allow (shots.why_not).

A browser's page comes from the browser extension: the page whose title the window title starts with, else the page
it reported last. Kept in memory only: after a restart the first Not work of the day may be asked for once more."""
import threading
import time
from collections import deque

STAY = (0, 10, 20, 30)          # minutes of Not work in front before a screenshot (0: off)
WORD_AGAIN = 30 * 60            # the same window title with a watched word: once in this long
WORDS_PER_HOUR = 6
ASK_GAP = 120                   # one ask per person in this long at most
PAGES_KEEP = 3600               # the pages the extension reported, kept this long per person and per address

_LOCK = threading.Lock()
_PAGES: dict[str, deque] = {}   # norm user or "ip:" + address -> (start, end, host, title)
_STATE: dict[str, dict] = {}    # norm user -> what was asked, and since when Not work has been in front
_CATS: dict[str, tuple[float, str]] = {}


def note_page(user: str, ip: str, t: int, secs: int, host: str, title: str) -> None:
    """The extension reported a page in front (extension.py, as it arrives)."""
    from .worktime import norm_user
    if not host:
        return
    now = time.time()
    with _LOCK:
        for k in ([norm_user(user)] if user else []) + (["ip:" + ip] if ip else []):
            q = _PAGES.setdefault(k, deque(maxlen=200))
            q.append((t, t + secs, host, title))
            while q and q[0][1] < now - PAGES_KEEP:
                q.popleft()
        if len(_PAGES) > 5000:
            _PAGES.clear()


def page_of(user: str, ip: str, title: str, now: float) -> str:
    """The site in a browser window with this title now ('' when not known)."""
    from .worktime import norm_user
    with _LOCK:
        pages = list(_PAGES.get(norm_user(user), ())) or list(_PAGES.get("ip:" + ip, ()))
    for t, e, h, pt in reversed(pages):
        if len(pt) >= 3 and title.startswith(pt):
            return h
    for t, e, h, pt in reversed(pages):
        if e >= now - 360:
            return h
    return ""


def _category(site: str) -> str:
    from . import history
    now = time.time()
    got = _CATS.get(site)
    if got and got[0] > now - 600:
        return got[1]
    cat = ""
    try:
        with history._LOCK:
            db = history.connect()
            try:
                row = db.execute("SELECT MAX(category) FROM hourly WHERE site = ? AND category NOT IN ('', 'quic')",
                                 (site,)).fetchone()
                cat = (row and row[0]) or ""
            finally:
                db.close()
    except Exception:   # noqa: BLE001 - no history yet: not known
        cat = ""
    if len(_CATS) > 5000:
        _CATS.clear()
    _CATS[site] = (now, cat)
    return cat


def mark(user: str, ip: str, seg: dict, st: dict, now: float) -> str:
    """How the stretch counts by the group's settings: work, neutral or not ('' when not at the keyboard)."""
    from . import appcat, worktime
    from .devices import site_of
    if seg.get("st") != "a":
        return ""
    app = seg.get("app") or ""
    if seg.get("browser") or appcat.table().get(app) == "browser":
        h = page_of(user, ip, seg.get("title") or "", now)
        return worktime.mark_of(h, _category(site_of(h)), st)[0] if h else "neutral"
    return worktime.app_mark_of(app, appcat.table().get(app, ""), st)[0]


def asks(ip: str, group: str, g: dict, mine: dict[str, list[dict]], now: float | None = None) -> list[dict]:
    """The screenshots to ask this PC for: {user, app, why} (at most one per person)."""
    from . import searches, worktime
    if not g.get("on") or not (g.get("first_not") or g.get("stay") or g.get("words")):
        return []
    now = time.time() if now is None else now
    st = worktime.settings(group)
    day = time.strftime("%Y-%m-%d", time.localtime(now))
    out = []
    for user, segs in mine.items():
        if not user or not segs:
            continue
        key = worktime.norm_user(user)
        with _LOCK:
            s = _STATE.setdefault(key, {})
        if s.get("day") != day:
            s.clear()
            s["day"] = day
        cur = None
        for seg in sorted(segs, key=lambda x: x["s"]):
            m = mark(user, ip, seg, st, now)
            if m == "not":
                if not s.get("run"):
                    s["run"] = seg["s"]
            elif seg.get("st") != "a" or m in ("work", "neutral"):
                s.pop("run", None)
            cur = (seg, m)
        seg, m = cur
        if seg.get("st") != "a" or seg["e"] < now - 90 or now - s.get("asked", 0) < ASK_GAP:
            continue
        why = ""
        title = seg.get("title") or ""
        if g.get("words") and title and searches.concern(title):
            seen = s.setdefault("words", {})
            hour = [t for t in seen.values() if t > now - 3600]
            if now - seen.get(title, 0) > WORD_AGAIN and len(hour) < WORDS_PER_HOUR:
                seen[title] = now
                why = "word"
        if not why and m == "not" and g.get("first_not") and not s.get("first"):
            s["first"] = now
            why = "first-not"
        stay = int(g.get("stay") or 0) * 60
        if not why and m == "not" and stay and s.get("run") and now - s["run"] >= stay \
                and now - max(s.get("stayed", 0), s["run"]) >= stay:
            s["stayed"] = now
            why = "long-stay"
        if why:
            s["asked"] = now
            out.append({"user": user, "app": seg.get("app") or "", "why": why})
    with _LOCK:
        if len(_STATE) > 5000:
            _STATE.clear()
    return out
