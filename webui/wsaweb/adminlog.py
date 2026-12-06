"""Admin log viewer: who changed what, and sign-ins (admin.jsonl, newest first)."""
import json
import os

from fastapi import APIRouter, Depends, Query

from .auth import ADMIN_LOG, admin_user

router = APIRouter(prefix="/api/adminlog")
READ_MAX = 8 << 20  # the newest 8 MB is plenty for the viewer


def _tail() -> list[dict]:
    out = []
    for path in (ADMIN_LOG + ".1", ADMIN_LOG):  # (logrotate keeps the previous one as .1)
        try:
            with open(path, "rb") as f:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - READ_MAX))
                data = f.read()
        except OSError:
            continue
        lines = data.split(b"\n")
        if size > READ_MAX:
            lines = lines[1:]  # the first line is cut
        for ln in lines:
            try:
                r = json.loads(ln)
                if isinstance(r, dict) and isinstance(r.get("t"), (int, float)):
                    if not r.get("action") and r.get("what"):  # older entries name the area in "what"
                        r["action"] = r.pop("what")
                    out.append(r)
            except ValueError:
                pass
    return out


@router.get("")
def get_log(user: str = Depends(admin_user), limit: int = Query(100, ge=1, le=1000), before: float = 0,
            who: str = Query("", max_length=128), action: str = Query("", max_length=64),
            q: str = Query("", max_length=200)):
    rows = _tail()
    users = sorted({str(r.get("user", "")) for r in rows})
    actions = sorted({str(r.get("action", "")) for r in rows})
    sel = []
    for r in reversed(rows):
        if before and r["t"] >= before:
            continue
        if who and r.get("user") != who:
            continue
        if action and r.get("action") != action:
            continue
        if q and q.lower() not in json.dumps(r).lower():
            continue
        sel.append(r)
        if len(sel) > limit:
            break
    more = len(sel) > limit
    undone = {r["reverts"] for r in rows if r.get("reverts")}
    sel = [{**r, "undone": True} if r.get("id") in undone else r for r in sel]
    return {"rows": sel[:limit], "more": more, "users": users, "actions": actions}
