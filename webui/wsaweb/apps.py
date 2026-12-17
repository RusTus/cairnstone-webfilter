"""Apps: programs and services the filter recognises (dnsfilter/apps.json), for the Policy page.

A group blocks an app with "app:<id>" in its block_categories (its site names and its protocol greeting) and,
where the admin also wants it, "app:<id>:ports" (a rough match by port, which can catch other programs).
Protected apps (Teams, Zoom, Microsoft 365...) are never stopped by another app's rule; the admin can change
which apps are protected (LOCAL: {"protect": [...], "unprotect": [...]}).

The preview ("what would this break?") reads what the filter saw in the last days (history.apps_seen).
"""
import json
import os
import tempfile
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .auth import admin_user, audit, current_user

_REPO = os.path.join(os.path.dirname(__file__), "..", "..", "dnsfilter", "apps.json")
FILE = os.environ.get("WSA_APPS_FILE") or ("/usr/local/lib/wsa/apps.json"
                                          if os.path.exists("/usr/local/lib/wsa/apps.json") else _REPO)
LOCAL = os.environ.get("WSA_APPS_LOCAL", "/etc/wsa/apps.json")
HOW = {"name": "Site names", "greeting": "Protocol greeting", "port": "Port (rough)"}

_cache: dict = {"stamp": None, "data": None}


def _local() -> dict:
    try:
        with open(LOCAL) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    return {k: [x for x in d.get(k, []) if isinstance(x, str)] for k in ("protect", "unprotect")}


def load() -> dict:
    """{kinds, apps: [{id, name, kind, names, detect, ports, protected, protected_builtin, abused, breaks}]}"""
    try:
        stamp = (os.stat(FILE).st_mtime_ns, os.stat(LOCAL).st_mtime_ns if os.path.exists(LOCAL) else 0)
    except OSError:
        return {"kinds": {}, "apps": []}
    if _cache["stamp"] != stamp:
        with open(FILE) as f:
            raw = json.load(f)
        loc = _local()
        apps = []
        for a in raw.get("apps", []):
            builtin = bool(a.get("protected"))
            apps.append({"id": a["id"], "name": a.get("name", a["id"]), "kind": a.get("kind", ""),
                         "names": a.get("names", []), "detect": a.get("detect", []), "ports": a.get("ports", []),
                         "protected_builtin": builtin, "abused": bool(a.get("abused")),
                         "protected": (builtin or a["id"] in loc["protect"]) and a["id"] not in loc["unprotect"],
                         "breaks": a.get("breaks", "")})
        _cache["data"] = {"kinds": raw.get("kinds", {}), "apps": apps}
        _cache["stamp"] = stamp
    return _cache["data"]


def abused() -> dict:
    """{id: name} of apps often used by scammers and attackers."""
    return {a["id"]: a["name"] for a in load()["apps"] if a["abused"]}


def by_id() -> dict:
    return {a["id"]: a for a in load()["apps"]}


def rule_keys() -> set[str]:
    """Everything a group may list for apps in block_categories."""
    out = set()
    for a in load()["apps"]:
        out.add("app:" + a["id"])
        if a["ports"]:
            out.add("app:" + a["id"] + ":ports")
    return out


def label(category: str) -> str | None:
    """A readable name for an app category ("app:steam" -> "Steam (app)"), else None."""
    if not category or not category.startswith("app:"):
        return None
    rest = category[4:]
    ports = rest.endswith(":ports")
    a = by_id().get(rest[:-6] if ports else rest)
    name = a["name"] if a else rest
    return name + (" (by port)" if ports else " (app)")


router = APIRouter(prefix="/api/apps")


@router.get("")
def get_apps(user: str = Depends(current_user)):
    d = load()
    from . import wall
    return {**d, "how": HOW, "it_tools": wall.load()["it_tools"]}


@router.get("/preview")
def preview(app: str = Query(..., max_length=40), group: str = Query("", max_length=64),
            ports: bool = False, days: int = Query(7, ge=1, le=90), user: str = Depends(current_user)):
    """What blocking `app` (and its port match) for `group` would have stopped in the last `days`."""
    a = by_id().get(app)
    if not a:
        raise HTTPException(404, "Unknown app.")
    from . import history
    since = int(time.time()) - days * 86400
    hows = ["name", "greeting"] + (["port"] if ports else [])
    gw, ga = ("AND grp = ?", [group]) if group else ("", [])
    with history._LOCK:
        db = history.connect()
        try:
            rows = db.execute(
                f"SELECT client, how, SUM(conns), MIN(hour), MAX(hour) FROM apps_seen WHERE app = ? AND hour >= ? {gw} "
                f"AND how IN ({','.join('?' * len(hows))}) GROUP BY client, how", [app, since, *ga, *hows]).fetchall()
            port_only = db.execute(
                f"SELECT SUM(conns), COUNT(DISTINCT client) FROM apps_seen WHERE app = ? AND hour >= ? {gw} AND how = 'port'",
                [app, since, *ga]).fetchone()
            devices = sorted({r[0] for r in rows})
            protected = {x["id"]: x for x in load()["apps"] if x["protected"] and x["id"] != app}
            also = []
            if devices and protected:
                q = (f"SELECT app, COUNT(DISTINCT client) FROM apps_seen WHERE hour >= ? AND app IN "
                     f"({','.join('?' * len(protected))}) AND client IN ({','.join('?' * len(devices))}) GROUP BY app")
                also = db.execute(q, [since, *protected, *devices]).fetchall()
        finally:
            db.close()
    by_how = {}
    for r in rows:
        by_how[r[1]] = by_how.get(r[1], 0) + r[2]
    from .devices import Ident
    ident = Ident()
    per: dict[str, int] = {}
    for r in rows:
        per[r[0]] = per.get(r[0], 0) + r[2]
    top = sorted(per.items(), key=lambda x: -x[1])[:8]
    return {"app": a, "days": days, "group": group, "connections": sum(by_how.values()), "devices": len(devices),
            "by_how": by_how, "how": HOW,
            "port_only": {"connections": port_only[0] or 0, "devices": port_only[1] or 0},
            "top": [{"client": c, "name": ident.admin_name(c) or ident.auto_name(c), "connections": n} for c, n in top],
            "protected_also": [{"app": x[0], "name": protected[x[0]]["name"], "devices": x[1]} for x in also]}


@router.get("/seen")
def seen(group: str = Query("", max_length=64), days: int = Query(7, ge=1, le=90), user: str = Depends(current_user)):
    """Per app: connections and devices recognised in the last `days` (by name or greeting; port-only apart)."""
    from . import history
    since = int(time.time()) - days * 86400
    gw, ga = ("AND grp = ?", [group]) if group else ("", [])
    with history._LOCK:
        db = history.connect()
        try:
            rows = db.execute(
                f"SELECT app, SUM(CASE WHEN how != 'port' THEN conns ELSE 0 END), "
                f"COUNT(DISTINCT CASE WHEN how != 'port' THEN client END), SUM(CASE WHEN how = 'port' THEN conns ELSE 0 END) "
                f"FROM apps_seen WHERE hour >= ? {gw} GROUP BY app", [since, *ga]).fetchall()
        finally:
            db.close()
    return {"days": days, "group": group,
            "apps": {r[0]: {"connections": r[1] or 0, "devices": r[2] or 0, "port_only": r[3] or 0} for r in rows}}


@router.get("/seen/devices")
def seen_devices(app: str = Query(..., max_length=40), days: int = Query(7, ge=1, le=90),
                 user: str = Depends(current_user)):
    """The devices behind an app's "Seen on N devices" (by name or greeting, as counted there), most used first."""
    if app not in by_id():
        raise HTTPException(404, "Unknown app.")
    from . import history
    since = int(time.time()) - days * 86400
    with history._LOCK:
        db = history.connect()
        try:
            rows = db.execute(
                "SELECT client, SUM(conns), MAX(hour) FROM apps_seen WHERE app = ? AND hour >= ? AND how != 'port' "
                "GROUP BY client ORDER BY SUM(conns) DESC LIMIT 500", [app, since]).fetchall()
        finally:
            db.close()
    from .devices import Ident
    ident = Ident()
    return {"app": app, "days": days,
            "devices": [{"client": c, "name": ident.admin_name(c) or ident.auto_name(c), "user": ident.user(c),
                         "connections": n or 0, "last": last} for c, n, last in rows]}


class ProtectIn(BaseModel):
    protect: list[str] = Field(default_factory=list, max_length=200)


@router.put("/protected")
def put_protected(body: ProtectIn, user: str = Depends(admin_user)):
    """Which apps are protected (the whole list, replacing the built-in choice where it differs)."""
    apps = by_id()
    want = set(body.protect)
    unknown = want - set(apps)
    if unknown:
        raise HTTPException(422, "Unknown app: " + ", ".join(sorted(unknown))[:200])
    d = {"protect": sorted(i for i in want if not apps[i]["protected_builtin"]),
         "unprotect": sorted(i for i, a in apps.items() if a["protected_builtin"] and i not in want)}
    before = {i for i, a in apps.items() if a["protected"]}
    os.makedirs(os.path.dirname(LOCAL) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(LOCAL) or ".", prefix=".apps-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1)
    os.chmod(tmp, 0o644)
    os.replace(tmp, LOCAL)
    from .policy import RELOAD
    import subprocess
    r = subprocess.run(RELOAD, capture_output=True, text=True, timeout=30)
    if before != want:
        audit(user, "settings", what="protected-apps", added=sorted(want - before), removed=sorted(before - want))
    if r.returncode != 0:
        raise HTTPException(500, "Saved, but the filter did not reload: " + r.stderr.strip()[-300:])
    return get_apps(user)
