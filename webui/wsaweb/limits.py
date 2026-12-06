"""Time and data limits (a policy group's [[group.limit]]): minutes and/or megabytes a day, per device, for some
categories or for all traffic. Counted here from today's logs (box local day); the devices that have used a limit
up are written to the filter's limits file (address -> categories, "*" = everything), and the filter blocks those
categories for them until midnight. The allow list still wins.

How time is counted: a minute counts when the device looked up or connected to a site in the limit's categories
in it, or had a connection to one open (from the connection's length when it ended). Rough on purpose: a tab left
open on a video site counts, a page read for ten minutes after it loaded may not.
"""
import json
import os
import tempfile
import threading
import time

from fastapi import APIRouter, Depends

from .auth import current_user

router = APIRouter(prefix="/api/limits")
STATE_DIR = os.environ.get("WSA_STATE_DIR", "/var/lib/wsa/web")
LIMITS_FILE = os.environ.get("WSA_LIMITS_FILE", os.path.join(STATE_DIR, "limits.json"))
EVERY = float(os.environ.get("WSA_LIMITS_EVERY", "60"))
SHOW = 50  # devices shown per limit (most used first)
_LOCK = threading.Lock()


def _today() -> int:
    t = time.localtime()
    return int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, -1)))


def usage(events: list, since: int, groups: list[dict]) -> tuple[dict, list[dict]]:
    """(the filter's file: address -> categories used up, per group and limit: the devices and their use)."""
    from .activity import BLOCKED
    limited = {g["name"]: g["limit"] for g in groups if g.get("limit")}
    out_groups = [{"group": n, "limits": [{**lim, "devices": []} for lim in ls]} for n, ls in limited.items()]
    if not limited:
        return {}, out_groups
    group_of: dict[str, str] = {}
    cat_of: dict[tuple[str, str], str] = {}
    site_cat: dict[str, str] = {}
    # per (client, group, limit index): minutes (set) and bytes
    use: dict[tuple[str, str, int], list] = {}

    def add(client: str, cats: set, minutes: range | None, nbytes: int) -> None:
        g = group_of.get(client)
        for i, lim in enumerate(limited.get(g, ())):
            want = lim.get("categories") or []
            if want and not cats.intersection(want):
                continue
            u = use.setdefault((client, g, i), [set(), 0])
            if minutes is not None:
                u[0].update(minutes)
            u[1] += nbytes

    for e in events:
        if e.t < since:
            continue
        if e.group:
            group_of[e.client] = e.group
        if e.kind == "end":
            c = cat_of.get((e.client, e.site)) or site_cat.get(e.site)
            start = max(since, e.t - max(0, e.secs))
            add(e.client, {c} if c else set(), range(start // 60, e.t // 60 + 1), e.bytes_up + e.bytes_down)
            continue
        if e.category and not e.category.startswith("limit:"):
            cat_of[(e.client, e.site)] = e.category
            site_cat.setdefault(e.site, e.category)
        if e.action in BLOCKED or (e.category or "").startswith("limit:"):
            continue
        add(e.client, {e.category} if e.category else set(), range(e.t // 60, e.t // 60 + 1), 0)

    over: dict[str, set] = {}
    by = {(g["group"]): g for g in out_groups}
    for (client, g, i), (mins, nbytes) in use.items():
        lim = limited[g][i]
        m, mb = len(mins), round(nbytes / 1e6, 1)
        hit = (lim.get("minutes") is not None and m >= lim["minutes"]) or (lim.get("mb") is not None and mb >= lim["mb"])
        if hit and group_of.get(client) == g:
            over.setdefault(client, set()).update(lim.get("categories") or ["*"])
        by[g]["limits"][i]["devices"].append({"client": client, "minutes": m, "mb": mb, "over": hit})
    for g in out_groups:
        for lim in g["limits"]:
            lim["devices_total"] = len(lim["devices"])
            lim["devices"] = sorted(lim["devices"], key=lambda d: (not d["over"], -d["minutes"], -d["mb"]))[:SHOW]
    return {k: sorted(v) for k, v in sorted(over.items())}, out_groups


def refresh() -> list[dict]:
    """Count today's use, rewrite the filter's file when it changed; return the per-limit view."""
    from . import activity, policy
    cfg, _ = policy._read()
    over, view = usage(activity.STORE.snapshot(), _today(), cfg.get("group", []))
    text = json.dumps(over, sort_keys=True)
    with _LOCK:
        try:
            with open(LIMITS_FILE) as f:
                same = f.read() == text
        except OSError:
            same = False
        if not same:
            try:
                d = os.path.dirname(os.path.abspath(LIMITS_FILE))
                os.makedirs(d, exist_ok=True)
                fd, tmp = tempfile.mkstemp(dir=d, prefix=".limits-")
                with os.fdopen(fd, "w") as f:
                    f.write(text)
                os.chmod(tmp, 0o644)
                os.replace(tmp, LIMITS_FILE)
            except OSError as e:
                print(f"limits: {e}", flush=True)
    return view


def _loop() -> None:
    while True:
        time.sleep(EVERY)
        try:
            refresh()
        except Exception as e:  # noqa: BLE001 - never let one bad round stop it for good
            print(f"limits: {e}", flush=True)


def start() -> None:
    if EVERY > 0:
        threading.Thread(target=_loop, daemon=True, name="limits").start()


@router.get("")
def get_limits(user: str = Depends(current_user)):
    return {"groups": refresh(), "since": _today(), "time": int(time.time())}
