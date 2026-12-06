"""Getting started: a checklist shown to administrators after installing, until they finish it. Each step's state is
read live from the box (nothing is duplicated here); this file only remembers whether the checklist was finished."""
import json
import os
import tempfile
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .auth import STATE_DIR, audit, current_user

STATE = os.path.join(STATE_DIR, "setup.json")
SECURITY = ("malware", "phishing", "cryptojacking")

router = APIRouter(prefix="/api/setup")


def _load() -> dict:
    try:
        with open(STATE) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def done() -> bool:
    return bool(_load().get("done"))


def _backup_downloaded() -> bool:
    from .adminlog import _tail
    return any(r.get("action") == "backup" and r.get("what") == "download" for r in _tail())


@router.get("")
def get_setup(user: str = Depends(current_user)):
    from . import alerts, connection, lists, policy, requests, status, totp
    br = status.bridge()
    try:
        on = {c for c, x in lists.parse(lists._read()).items() if x["enabled"]}
    except HTTPException:  # no list settings (yet): nothing turned on
        on = set()
    have = {x["category"] for x in status.lists()}
    cfg, _ = policy._read()
    groups = cfg.get("group", [])
    first = groups[0] if groups else {}
    a = alerts.load()
    return {
        "done": done(),
        "bridge": {"ok": bool(br.get("up") and br.get("confirmed")), "wan": br.get("wan"), "lan": br.get("lan"),
                   "up": br.get("up"), "confirmed": br.get("confirmed")},
        "connection": connection.mode(),
        "group": first.get("name"),
        "lists": {"enabled": sorted(on), "downloaded": sorted(have)},
        "blocked": first.get("block_categories", []),
        "mode": policy.mode(),
        "alerts": bool(a.get("email", {}).get("enabled") or a.get("webhook", {}).get("enabled")),
        "twostep": totp.enabled(user),
        "backup": _backup_downloaded(),
        "requests": requests.enabled(),
        "recommended": list(SECURITY),
    }


class Done(BaseModel):
    done: bool


@router.put("")
def put_setup(body: Done, user: str = Depends(current_user)):
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".setup-")
    with os.fdopen(fd, "w") as f:
        json.dump({"done": body.done, "t": int(time.time()), "by": user}, f)
    os.replace(tmp, STATE)
    audit(user, "setup", what="finished" if body.done else "reopened")
    return {"done": body.done}
