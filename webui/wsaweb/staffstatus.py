"""What the block page's "My status" page shows staff: each policy group's blocked and warned categories, its
limits, and each device's recent access requests. Written as one file into the block page's own folder (the
requests spool, which it can read and the web interface can write); the block page shows a device only its own.
Rewritten every EVERY seconds when something changed.
"""
import json
import os
import tempfile
import threading
import time

EVERY = float(os.environ.get("WSA_STAFF_EVERY", "60"))
DAYS = 30
NAME = "staff-status.data"   # (not .json: the web interface picks up *.json there as new requests)


def path() -> str:
    from .requests import SPOOL
    return os.path.join(SPOOL, NAME)


def build(now: int | None = None) -> dict:
    from . import policy, requests
    now = now or int(time.time())
    cfg, _ = policy._read()
    groups = {}
    for g in cfg.get("group", []):
        acts = dict(x.split("=", 1) for x in g.get("category_actions", []) if "=" in x)
        cats = [c for c in g.get("block_categories", []) if ":" not in c]
        groups[g.get("name", "")] = {
            "block": [c for c in cats if acts.get(c, "block") == "block" or c in policy.HARD],
            "warn": [c for c in cats if acts.get(c) == "warn" and c not in policy.HARD],
            "allow_only": bool(g.get("allow_only")),
            "safe_search": bool(g.get("safe_search")),
            "limits": [{k: x[k] for k in ("categories", "minutes", "mb") if k in x} for x in g.get("limit", [])],
        }
    mine: dict[str, list] = {}
    for r in requests._load():
        if r.get("t", 0) < now - DAYS * 86400:
            continue
        mine.setdefault(r["client"], []).append({k: r[k] for k in ("site", "t", "status", "until") if r.get(k)})
    from . import signin, users
    out = {"groups": groups, "requests": {c: v[-20:] for c, v in mine.items()}}
    if signin.conf()["enabled"]:
        # the block page offers the sign-in page to devices with nobody signed in
        out["signin"] = True
        out["named"] = sorted(ip for ip, b in users.bindings().items() if users.is_current(b, now))
    return out


_last = {"text": None}


def write() -> bool:
    """Writes the file when it changed. True when written."""
    try:
        text = json.dumps(build(), sort_keys=True)
    except Exception as e:
        print(f"staffstatus: {e}", flush=True)
        return False
    p = path()
    if text == _last["text"] and os.path.exists(p):
        return False
    try:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix=".staff-")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)   # (the block page runs as its own user)
        os.replace(tmp, p)
    except OSError:
        return False
    _last["text"] = text
    return True


def _loop() -> None:
    while True:
        write()
        time.sleep(EVERY)


def start() -> None:
    if EVERY > 0:
        threading.Thread(target=_loop, daemon=True, name="staffstatus").start()
