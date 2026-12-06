"""New devices wait in a group: when on, a device first heard on the network after it was turned on goes to the chosen
policy group (Guests or Lockdown, say) until an administrator lets it in, or says what it is (What it is, on the
device's page or Logged-on users). Devices known before it was turned on are not affected.

By MAC address (from the device detector), so a device keeps its place when its address changes. Kept in
STATE_DIR/quarantine.json: {"enabled", "group", "since", "approved": [mac, ...]}.
"""
import json
import os
import re
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit, current_user

router = APIRouter(prefix="/api/quarantine")
FILE = os.path.join(STATE_DIR, "quarantine.json")
_LOCK = threading.Lock()
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def load() -> dict:
    d = {"enabled": False, "group": "", "since": 0, "approved": []}
    try:
        with open(FILE) as f:
            x = json.load(f)
        if isinstance(x, dict):
            d.update({k: x[k] for k in d if k in x})
    except (OSError, ValueError):
        pass
    return d


def _save(d: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".quarantine-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, FILE)


def held(ident=None) -> dict[str, str]:
    """Address -> MAC of the devices waiting (new since it was turned on, not let in, not IoT or a server)."""
    d = load()
    if not d["enabled"] or not d["group"]:
        return {}
    from . import devices, users
    ident = ident or devices.Ident()
    ok = set(d["approved"]) | set(devices.load_iot())
    srv = users.server_matcher()
    new = {mac for mac, rec in ident.sense.items() if int(rec.get("first") or 0) >= d["since"] and mac not in ok}
    return {ip: mac for ip, mac in ident.mac_of.items() if mac in new and not srv(ip)}


def assign() -> dict[str, str]:
    """Address -> the waiting group, for users.assignments (empty when off or the group is gone)."""
    from . import policy
    d = load()
    if not d["enabled"]:
        return {}
    names = {g["name"] for g in policy.get_policy("")["groups"]}
    if d["group"] not in names:
        return {}
    return {ip: d["group"] for ip in held()}


def approve(mac: str, user: str) -> bool:
    """Lets a device in (by MAC). True when it was waiting."""
    mac = mac.lower()
    with _LOCK:
        d = load()
        if not d["enabled"] or mac in d["approved"]:
            return False
        d["approved"] = (d["approved"] + [mac])[-5000:]
        _save(d)
    audit(user, "device-let-in", mac=mac)
    from . import users
    users.write_assign()
    return True


@router.get("")
def get_settings(user: str = Depends(current_user)):
    d = load()
    from . import devices
    ident = devices.Ident()
    h = held(ident)
    return {"enabled": d["enabled"], "group": d["group"], "since": d["since"],
            "waiting": [{"ip": ip, "mac": mac, "name": ident.admin_name(ip) or ident.auto_name(ip),
                         "first": int((ident.sense.get(mac) or {}).get("first") or 0)} for ip, mac in sorted(h.items())]}


class Settings(BaseModel):
    enabled: bool
    group: str = Field(default="", max_length=64)


@router.put("")
def put_settings(body: Settings, user: str = Depends(admin_user)):
    from . import policy, users
    pol = policy.get_policy("")["groups"]
    if body.enabled:
        g = next((x for x in pol if x["name"] == body.group), None)
        if g is None:
            raise HTTPException(422, "Choose the policy group new devices wait in.")
        if g.get("kind") == "iot":
            raise HTTPException(422, "Not the IoT group: it does no content filtering. Choose Guests or Lockdown, say.")
    with _LOCK:
        d = load()
        if body.enabled and not d["enabled"]:
            d["since"], d["approved"] = int(time.time()), []   # only devices heard from now on wait
        d["enabled"], d["group"] = body.enabled, body.group if body.enabled else d["group"]
        _save(d)
    audit(user, "new-devices-wait", enabled=body.enabled, group=body.group)
    users.write_assign()
    return get_settings(user)


class LetIn(BaseModel):
    ip: str = Field(default="", max_length=45)
    all: bool = False


@router.post("/let-in")
def let_in(body: LetIn, user: str = Depends(admin_user)):
    from . import devices, users
    ident = devices.Ident()
    h = held(ident)
    macs = list(h.values()) if body.all else [h[body.ip]] if body.ip in h else []
    if not macs:
        raise HTTPException(404, "That device is not waiting.")
    with _LOCK:
        d = load()
        d["approved"] = (d["approved"] + [m for m in macs if m not in d["approved"]])[-5000:]
        _save(d)
    audit(user, "device-let-in", macs=macs)
    users.write_assign()
    return {"let_in": len(macs)}
