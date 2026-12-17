"""Settings, Lansweeper: look devices and people up in the organisation's Lansweeper Cloud inventory.

Uses the Lansweeper Data API (GraphQL, https://api.lansweeper.com/api/v2/graphql) with a personal access token made in
Lansweeper Cloud (the site's gear at the top right, API client management), sent as "Authorization: Token ...". The token is
kept in CONF (mode 600) and never sent back to the browser. HTTPS with the certificate checked, as always.

A device is looked up by its network card (MAC) and its address; a person by the user name Lansweeper saw last logged
on. Answers are cached for a few minutes (the API allows 150 requests a minute). The fields asked for are the Data
API's asset fields; one the API does not know is left out and named on the Settings tab, so the rest keep working.
"""
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import admin_user, audit, current_user

CONF = os.environ.get("WSA_LANSWEEPER_CONF", "/etc/wsa/lansweeper.json")
API = os.environ.get("WSA_LANSWEEPER_API", "https://api.lansweeper.com/api/v2/graphql")
CACHE_SECS = 300
FIELDS = {  # what we show -> the Data API's field path
    "key": "key", "url": "url",
    "name": "assetBasicInfo.name", "type": "assetBasicInfo.type", "ip": "assetBasicInfo.ipAddress",
    "mac": "assetBasicInfo.mac", "domain": "assetBasicInfo.domain", "description": "assetBasicInfo.description",
    "user": "assetBasicInfo.userName", "user_domain": "assetBasicInfo.userDomain",
    "first_seen": "assetBasicInfo.firstSeen", "last_seen": "assetBasicInfo.lastSeen",
    "ip_location": "assetBasicInfo.ipLocation", "fqdn": "assetBasicInfo.fqdn",
    "manufacturer": "assetCustom.manufacturer", "model": "assetCustom.model", "serial": "assetCustom.serialNumber",
    "location": "assetCustom.location", "department": "assetCustom.department", "warranty": "assetCustom.warrantyDate",
    "os": "operatingSystem.caption", "os_version": "operatingSystem.version",
}

router = APIRouter(prefix="/api/lansweeper")
_lock = threading.Lock()
_cache: dict[str, tuple[float, object]] = {}
_unknown: set[str] = set()   # field paths the API refused (left out from then on)


class Problem(Exception):
    """Something the administrator can act on (shown as it is)."""


def load() -> dict:
    d = {"enabled": False, "token": "", "site_id": "", "site_name": ""}
    try:
        with open(CONF) as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            d.update({k: raw[k] for k in d if isinstance(raw.get(k), type(d[k]))})
    except (OSError, ValueError):
        pass
    return d


def _save(d: dict) -> None:
    os.makedirs(os.path.dirname(CONF), exist_ok=True)
    tmp = CONF + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(d, f)
    os.replace(tmp, CONF)


def _gql(token: str, query: str) -> dict:
    req = urllib.request.Request(API, data=json.dumps({"query": query}).encode(), method="POST",
                                 headers={"Authorization": "Token " + token, "Content-Type": "application/json",
                                          "Accept": "application/json", "User-Agent": "web-filter"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            d = json.loads(r.read(4 << 20) or b"{}")
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise Problem("Lansweeper refused the token (it may have expired, or not include this site). Make a new one "
                          "in Lansweeper Cloud: open your site, the gear at the top right, API client management. "
                          "Check the API client has this site ticked under Sites.")
        if e.code == 429:
            raise Problem("Lansweeper says too many requests: wait a minute.")
        # a GraphQL server answers a query it cannot run (an unknown field, say) with 400 and its reasons in the body
        try:
            d = json.loads(e.read(1 << 20) or b"{}")
        except (OSError, ValueError):
            d = None
        if isinstance(d, dict) and d.get("errors"):
            return d
        raise Problem(f"Lansweeper answered HTTP {e.code}.")
    except (OSError, ValueError) as e:
        raise Problem(f"Cannot reach Lansweeper Cloud ({API.split('/')[2]}): {getattr(e, 'reason', e)}. "
                      "The box needs to reach it over HTTPS.")
    if not isinstance(d, dict):
        raise Problem("Lansweeper sent an answer this box does not understand.")
    return d


def _errors(d: dict) -> list[str]:
    return [str(e.get("message", e)) for e in d.get("errors") or [] if e]


def sites(token: str) -> list[dict]:
    d = _gql(token, "{ authorizedSites { sites { id name } } }")
    errs = _errors(d)
    if errs and not d.get("data"):
        raise Problem("Lansweeper: " + "; ".join(errs)[:300])
    return [{"id": str(s.get("id")), "name": str(s.get("name") or s.get("id"))}
            for s in ((d.get("data") or {}).get("authorizedSites") or {}).get("sites") or [] if s.get("id")]


def _lit(v) -> str:
    """A GraphQL string literal (JSON's escaping is valid GraphQL)."""
    return json.dumps(str(v))


def _get(item: dict, path: str):
    if path in item:
        return item[path]
    cur = item
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def search(conf: dict, conditions: list[tuple[str, str, str]], limit: int = 10) -> tuple[list[dict], int]:
    """Assets matching any of the (field path, operator, value) conditions. Fields the API refuses are dropped and
    the search asked again. Returns (assets, total)."""
    if not conf["token"] or not conf["site_id"]:
        raise Problem("Lansweeper is not set up: Settings, Lansweeper.")
    for _ in range(6):
        paths = [p for p in FIELDS.values() if p not in _unknown]
        conds = ", ".join(f"{{ operator: {op}, path: {_lit(path)}, value: {_lit(val)} }}" for path, op, val in conditions)
        q = (f"{{ site(id: {_lit(conf['site_id'])}) {{ assetResources(assetPagination: {{ limit: {int(limit)}, page: FIRST }}, "
             f"fields: [{', '.join(_lit(p) for p in paths)}]"
             + (f", filters: {{ conjunction: OR, conditions: [{conds}] }}" if conditions else "") + ") "
             "{ total items } } }")
        d = _gql(conf["token"], q)
        errs = _errors(d)
        res = ((d.get("data") or {}).get("site") or {}).get("assetResources") or {}
        items = res.get("items") or []
        if errs and not items:
            # a field it cannot give: named in the error, or else found by asking for each field on its own
            bad = {p for p in paths for e in errs if p in e and p != "key"} or _probe(conf, paths)
            if bad:
                with _lock:
                    _unknown.update(bad)
                continue
            raise Problem("Lansweeper: " + "; ".join(errs)[:300])
        out = []
        for it in items:
            if isinstance(it, str):
                try:
                    it = json.loads(it)
                except ValueError:
                    continue
            if isinstance(it, dict):
                a = {k: _get(it, p) for k, p in FIELDS.items() if p not in _unknown}
                out.append({k: v for k, v in a.items() if v not in (None, "", [])})
        return out, int(res.get("total") or len(out))
    raise Problem("Lansweeper kept refusing the fields asked for.")


def _probe(conf: dict, paths: list[str]) -> set[str]:
    """The fields Lansweeper answers with an error when asked for alone (with the key, one asset)."""
    base = (f"{{ site(id: {_lit(conf['site_id'])}) {{ assetResources(assetPagination: {{ limit: 1, page: FIRST }}, "
            'fields: ["key"]) { total items } } }')
    if _errors(_gql(conf["token"], base)):
        return set()  # (not a field: the site itself answers with an error)
    bad = set()
    for p in paths:
        if p == "key":
            continue
        q = (f"{{ site(id: {_lit(conf['site_id'])}) {{ assetResources(assetPagination: {{ limit: 1, page: FIRST }}, "
             f'fields: ["key", {_lit(p)}]) {{ total items }} }} }}')
        try:
            if _errors(_gql(conf["token"], q)):
                bad.add(p)
        except Problem:
            bad.add(p)
    return bad


def _macs(mac: str) -> list[str]:
    h = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(h) != 12:
        return []
    pairs = [h[i:i + 2] for i in range(0, 12, 2)]
    return list(dict.fromkeys([":".join(pairs).upper(), ":".join(pairs).lower(), "-".join(pairs).upper(), h.upper()]))


def _cached(key: str, fn):
    now = time.time()
    with _lock:
        hit = _cache.get(key)
        if hit and hit[0] > now:
            return hit[1]
        if len(_cache) > 2000:
            _cache.clear()
    try:
        val = fn()
        ttl = CACHE_SECS
    except Problem as e:
        val, ttl = {"error": str(e)}, 60
    with _lock:
        _cache[key] = (now + ttl, val)
    return val


def device(ip: str = "", mac: str = "", name: str = "") -> dict:
    """The asset for a device: by its network card first, then its address, then its name (the short name, as
    Lansweeper keeps Windows computers)."""
    conf = load()
    if not conf["enabled"]:
        return {"enabled": False}

    def go():
        conds = [("assetBasicInfo.mac", "EQUAL", m) for m in _macs(mac)]
        if ip:
            conds.append(("assetBasicInfo.ipAddress", "EQUAL", ip))
        short = name.split(".")[0].strip()
        if re.fullmatch(r"[A-Za-z0-9_-]{1,63}", short):
            conds += [("assetBasicInfo.name", "EQUAL", n) for n in dict.fromkeys([short, short.upper(), short.lower()])]
        if not conds:
            return {"assets": []}
        items, _ = search(conf, conds, 5)
        want = set(x.lower() for x in _macs(mac))
        items.sort(key=lambda a: (str(a.get("mac", "")).lower() not in want, a.get("ip") != ip))
        return {"assets": items}
    r = _cached(f"d|{ip}|{mac.lower()}|{name.lower()}", go)
    return {"enabled": True, **r}


def person(user: str) -> dict:
    """The computers Lansweeper saw this user last logged on to."""
    conf = load()
    if not conf["enabled"]:
        return {"enabled": False}
    name = user.split("\\")[-1].split("@")[0].strip()
    if not name:
        return {"enabled": True, "assets": []}
    r = _cached("u|" + name.lower(), lambda: {"assets": search(conf, [("assetBasicInfo.userName", "EQUAL", name)], 10)[0]})
    return {"enabled": True, **r}


# ---- API ----
@router.get("")
def get_conf(user: str = Depends(current_user)):
    c = load()
    return {"enabled": c["enabled"], "has_token": bool(c["token"]), "site_id": c["site_id"], "site_name": c["site_name"],
            "api_host": API.split("/")[2], "left_out": sorted(_unknown)}


class Conf(BaseModel):
    enabled: bool
    token: str = Field("", max_length=4096)      # empty: keep the saved one
    site_id: str = Field("", max_length=200)
    site_name: str = Field("", max_length=200)


@router.put("")
def put_conf(body: Conf, user: str = Depends(admin_user)):
    c = load()
    token = body.token.strip() or c["token"]
    if body.enabled and (not token or not body.site_id):
        raise HTTPException(422, "Paste a token and choose the site first.")
    c.update(enabled=body.enabled, token=token, site_id=body.site_id, site_name=body.site_name)
    _save(c)
    with _lock:
        _cache.clear()
        _unknown.clear()
    audit(user, "lansweeper", enabled=body.enabled, site=body.site_name)
    return get_conf(user)


@router.delete("")
def forget(user: str = Depends(admin_user)):
    """Disconnect: the token and site are wiped from this box (the token itself stays valid in Lansweeper until it
    is deleted there)."""
    try:
        os.remove(CONF)
    except FileNotFoundError:
        pass
    with _lock:
        _cache.clear()
        _unknown.clear()
    audit(user, "lansweeper", enabled=False, disconnected=True)
    return get_conf(user)


class Token(BaseModel):
    token: str = Field("", max_length=4096)


@router.post("/sites")
def get_sites(body: Token, user: str = Depends(admin_user)):
    token = body.token.strip() or load()["token"]
    if not token:
        raise HTTPException(422, "Paste the token first.")
    try:
        return {"sites": sites(token)}
    except Problem as e:
        raise HTTPException(502, str(e))


@router.post("/test")
def test(user: str = Depends(admin_user)):
    c = load()
    try:
        names = [s["name"] for s in sites(c["token"]) if s["id"] == c["site_id"]]
        if not names:
            raise Problem("The token does not give access to the chosen site any more.")
        items, total = search(c, [], 1)
        notes = []
        if not total:
            total, notes = count(c)
        if total and not items:
            notes.append(f"Lansweeper counted {total} assets but sent none of their details, so device and person "
                         "look-ups will find nothing. Send this to support with the box's diagnostic report.")
    except Problem as e:
        raise HTTPException(502, str(e))
    return {"ok": True, "site": names[0], "assets": total, "sample": items[:1], "left_out": sorted(_unknown),
            "notes": notes}


def count(conf: dict) -> tuple[int, list[str]]:
    """When the search finds nothing: ask for the site's assets with the one field every asset has, and keep what
    Lansweeper says about it (an error that came with an empty answer, or how many it has), for Test connection."""
    q = (f"{{ site(id: {_lit(conf['site_id'])}) {{ assetResources(assetPagination: {{ limit: 1, page: FIRST }}, "
         'fields: ["key"]) { total items } } }')
    d = _gql(conf["token"], q)
    res = ((d.get("data") or {}).get("site") or {}).get("assetResources") or {}
    total = int(res.get("total") or len(res.get("items") or []))
    return total, ["Lansweeper: " + e[:300] for e in _errors(d)][:3]


@router.get("/device")
def get_device(ip: str = "", mac: str = "", name: str = "", user: str = Depends(current_user)):
    return device(ip.strip()[:64], mac.strip()[:32], name.strip()[:253])


@router.get("/person")
def get_person(name: str, user: str = Depends(current_user)):
    return person(name[:200])
