"""Category list downloads: turn categories on and off in /etc/wsa/lists.conf, and start a download.

A category is on when it has uncommented lines in lists.conf ("<category> <source>"), off when its lines are
commented out ("#<category> <source>"). Other lines and comments are kept as they are. Turning a category off
also removes its downloaded file, so the filter stops using it at the next reload.
"""
import json
import os
import re
import subprocess
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .auth import current_user
from .status import LISTS_DIR, lists as downloaded_lists

CONF = os.environ.get("WSA_LISTS_CONF", "/etc/wsa/lists.conf")
START = os.environ.get("WSA_LISTS_START", "systemctl start --no-block wsa-lists.service").split()
RUNNING = os.environ.get("WSA_LISTS_RUNNING", "systemctl is-active wsa-lists.service").split()
RELOAD = os.environ.get("WSA_RELOAD", "systemctl reload wsa-dns").split()
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
LINE = re.compile(r"^(#\s*)?([a-z0-9_-]{1,40})\s+((?:https://|ut1:)\S+)\s*$")
# rough sizes, so the admin knows before turning a big list on (domains, extra filter memory in MB)
BIG = {"adult": (4_600_000, 550), "threats": (900_000, 120),
       "newly_registered": (2_800_000, 350)}

router = APIRouter(prefix="/api/lists")
_LOCK = threading.Lock()


def parse(text: str) -> dict[str, dict]:
    """category -> {enabled, sources}; a category is on if any of its lines is on."""
    out: dict[str, dict] = {}
    for line in text.splitlines():
        m = LINE.match(line.strip())
        if not m:
            continue
        c = out.setdefault(m[2], {"enabled": False, "sources": []})
        c["enabled"] |= not m[1]
        c["sources"].append(m[3])
    return out


def toggle(text: str, category: str, on: bool) -> str:
    lines = text.split("\n")
    for i, line in enumerate(lines):
        m = LINE.match(line.strip())
        if not m or m[2] != category:
            continue
        lines[i] = f"{m[2]:<16} {m[3]}" if on else f"#{m[2]:<15} {m[3]}"
    return "\n".join(lines)


def running() -> bool:
    try:
        r = subprocess.run(RUNNING, capture_output=True, text=True, timeout=5)
        return r.stdout.strip() in ("activating", "active", "reloading")
    except (OSError, subprocess.SubprocessError):
        return False


def _read() -> str:
    try:
        with open(CONF) as f:
            return f.read()
    except OSError:
        raise HTTPException(500, f"Cannot read {CONF}.")


def _write(text: str) -> None:
    d = os.path.dirname(os.path.abspath(CONF))
    try:
        fd, tmp = tempfile.mkstemp(prefix=".lists-", dir=d)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, CONF)
    except OSError as e:
        raise HTTPException(500, f"Cannot write the settings in {d}: {e.strerror}.")


def _audit(user: str, **what) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, **what}) + "\n")
    except OSError:
        pass


def _start() -> bool:
    try:
        return subprocess.run(START, capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


@router.get("")
def get_lists(user: str = Depends(current_user)):
    conf = parse(_read())
    have = {x["category"]: x for x in downloaded_lists()}
    out = []
    for cat, c in conf.items():
        d = have.get(cat)
        big = BIG.get(cat)
        out.append({"category": cat, "enabled": c["enabled"], "sources": c["sources"],
                    "downloaded": bool(d), "domains": d["domains"] if d else 0, "updated": d["updated"] if d else None,
                    "big": {"domains": big[0], "memory_mb": big[1]} if big else None})
    return {"categories": out, "running": running()}


SEARCH_MAX = 200
SEARCH_RE = re.compile(r"[a-z0-9._-]{2,100}")
SKIP = ("0.0.0.0", "127.0.0.1", "::", "::1")


def _entry(line: str) -> str:
    """The site a list line names (plain, hosts-file and adblock lines, as the filter reads them)."""
    line = re.split(r"[#!]", line, maxsplit=1)[0].split()
    if not line:
        return ""
    e = line[1] if line[0] in SKIP and len(line) > 1 else line[0]
    return e.removeprefix("||").removesuffix("^").rstrip(".").lower()


def matching(q: str, category: str, cap: int) -> list[str] | None:
    """Every site in one downloaded list whose name holds Q (at most CAP; None when there are more)."""
    path = os.path.join(LISTS_DIR, category + ".txt")
    pat = "^[^#!]*" + q.replace(".", "[.]")
    try:
        r = subprocess.run(["grep", "-E", "-i", "--", pat, path], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return []
    out, seen = [], set()
    for line in r.stdout.decode("utf-8", "replace").splitlines():
        e = _entry(line)
        if e and q in e and e not in seen:
            if len(out) >= cap:
                return None
            seen.add(e)
            out.append(e)
    return out


@router.get("/search")
def search(q: str, category: str = "", user: str = Depends(current_user)):
    """Look inside the downloaded lists: lines holding Q (part of a site name), with their line numbers, in one
    list or all; and whether a category correction covers the site."""
    from . import corrections, policy
    q = q.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    if not SEARCH_RE.fullmatch(q):
        raise HTTPException(422, "Type part of a site name (letters, digits, dots and dashes; at least 2).")
    have = [x["category"] for x in downloaded_lists()]
    if category and category not in have:
        raise HTTPException(404, "That list is not downloaded.")
    try:
        cfg, _ = policy._read()
        fixes = {c.get("site", ""): c.get("category", "") for c in cfg.get("correction") or []}
    except HTTPException:
        fixes = {}

    def corrected(site: str):
        name = site
        while True:
            if name in fixes:
                return {"site": name, "category": fixes[name]}
            if "." not in name:
                return None
            name = name.split(".", 1)[1]

    results, counts, more = [], {}, False
    for cat in ([category] if category else have):
        path = os.path.join(LISTS_DIR, cat + ".txt")
        try:
            # (only before a comment: "# from example.com" is not an entry; Q is letters, digits, dots and dashes)
            pat = "^[^#!]*" + q.replace(".", "[.]")
            r = subprocess.run(["grep", "-n", "-E", "-i", "-m", str(SEARCH_MAX + 1), "--", pat, path],
                               capture_output=True, timeout=30)
            n = subprocess.run(["grep", "-c", "-E", "-i", "--", pat, path], capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            continue
        try:
            counts[cat] = int(n.stdout.strip() or 0)
        except ValueError:
            counts[cat] = 0
        for raw in r.stdout.decode("utf-8", "replace").splitlines():
            num, _, line = raw.partition(":")
            e = _entry(line)
            if not e or q not in e:
                continue
            if len(results) >= SEARCH_MAX:
                more = True
                break
            results.append({"category": cat, "line": int(num), "entry": e, "corrected": corrected(e)})
    # exact and shortest names first: the site itself before everything that only contains its name
    results.sort(key=lambda x: (x["entry"] != q and not x["entry"].endswith("." + q), len(x["entry"])))
    return {"q": q, "results": results, "counts": {c: n for c, n in counts.items() if n}, "more": more or any(
        n > SEARCH_MAX for n in counts.values())}


class Switch(BaseModel):
    enabled: bool
    force: bool = False  # turn a large list on although the box seems short of memory


@router.put("/{category}")
def set_list(category: str, body: Switch, user: str = Depends(current_user)):
    with _LOCK:
        text = _read()
        conf = parse(text)
        if category not in conf:
            raise HTTPException(404, "Unknown category.")
        big = BIG.get(category)
        if body.enabled and big and not conf[category]["enabled"] and not body.force:
            from .status import memory
            mem = memory()
            need = big[1] * 2 + 100  # while it reloads the filter holds the old and the new lists
            if mem and mem["available_mb"] < need:
                raise HTTPException(409, f"This box has {mem['available_mb']} MB of memory free; the "
                                         f"{category} list needs about {need} MB while it loads. The filter could run "
                                         "out of memory (traffic then passes unfiltered).")
        if conf[category]["enabled"] != body.enabled:
            _write(toggle(text, category, body.enabled))
            _audit(user, what="list", category=category, enabled=body.enabled)
        reloaded = None
        if not body.enabled:
            path = os.path.join(LISTS_DIR, category + ".txt")
            if os.path.exists(path):
                try:
                    os.unlink(path)
                except OSError as e:
                    raise HTTPException(500, f"Turned off, but could not remove {path}: {e.strerror}.")
                reloaded = subprocess.run(RELOAD, capture_output=True, text=True, timeout=30).returncode == 0
    started = _start() if body.enabled else False
    return {"category": category, "enabled": body.enabled, "download_started": started, "reloaded": reloaded}


@router.post("/update")
def update_now(user: str = Depends(current_user)):
    if not _start():
        raise HTTPException(500, "Could not start the download.")
    _audit(user, what="lists-update")
    return {"ok": True}
