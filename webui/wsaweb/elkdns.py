"""The PC behind a domain controller's lookup, from an Elk (Elasticsearch) node's DNS question log.

The filter sees a domain controller's lookups, not the PC's (via.py matches them to the connection that followed,
which leaves "PC unknown" when nothing followed). When the DCs log the questions they receive (Windows DNS debug
log, shipped to Elasticsearch), the log says which PC asked. For an alert on a lookup through a DC that is "PC unknown"
or only "likely: matched by address", this asks Elasticsearch which client addresses asked the DC that name from 2
minutes before to 30 seconds after, leaving out questions another DC forwarded, and shows the PC that asked most
("from DNS log"), the others counted.

Elasticsearch never holds anything up: the wall and the Intrusions page only read what is already known, and a name
not looked up yet is queued for a background worker (it shows a refresh later); emails and webhooks wait at most
WAIT seconds. Each call times out after TIMEOUT seconds; an error makes the box wait BACKOFF seconds. Answers are kept
CACHE_TTL seconds per name, DC and minute.

Settings in STATE_DIR/elkdns.json: {enabled, url, key (an API key that can only read the index), ca (PEM, optional:
the node's own CA), index, relays: [{ip, label}] (DNS relays that are not PCs)}. TLS is always verified; the key is
never shown again.
"""
import ipaddress
import json
import os
import queue
import re
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.request

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit

router = APIRouter(prefix="/api/elkdns")
FILE = os.path.join(STATE_DIR, "elkdns.json")
BEFORE, AFTER = 120, 30
TIMEOUT = 2.0
WAIT = 2.0
BACKOFF = 60
CACHE_TTL = 600
CACHE_MAX = 5000
SHOW = 20
URL_RE = re.compile(r"^https://[A-Za-z0-9.\-\[\]:]+(:\d{1,5})?/?$")
INDEX_RE = re.compile(r"^[a-z0-9][a-z0-9_.\-*]{0,99}$")
NAME_RE = re.compile(r"^(\*\.)?[a-z0-9_.\-]{1,253}$")   # "*.example.com": any name under the domain
_LOCK = threading.Lock()
_cache: dict = {}            # (name, dc, minute) -> (at, result or None)
_pending: set = set()
_q: "queue.Queue" = queue.Queue(maxsize=500)
_state = {"error": None, "error_at": 0.0, "ok_at": 0.0, "calls": 0, "worker": None, "conf": None, "conf_at": 0.0}


def _load() -> dict:
    try:
        with open(FILE) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def settings(d: dict | None = None) -> dict:
    d = _load() if d is None else d
    return {"enabled": bool(d.get("enabled")), "url": d.get("url", ""), "key": d.get("key", ""), "ca": d.get("ca", ""),
            "index": d.get("index") or "logs-dnsquery-*",
            "relays": [r for r in d.get("relays", []) if isinstance(r, dict) and r.get("ip")]}


def _conf() -> dict:
    """The settings, re-read at most every 5 seconds."""
    now = time.monotonic()
    if _state["conf"] is None or now - _state["conf_at"] > 5:
        _state["conf"], _state["conf_at"] = settings(), now
    return _state["conf"]


def on() -> bool:
    c = _conf()
    return c["enabled"] and bool(c["url"]) and bool(c["key"])


def relays() -> dict[str, str]:
    return {r["ip"]: r.get("label") or "DNS relay" for r in _conf()["relays"]}


def _ctx(ca: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context()   # always verified; the node's own CA trusted too when given
    if ca.strip():
        ctx.load_verify_locations(cadata=ca)
        # (chain and name still checked; only the extra strict rules are off: a node's own CA, as Elasticsearch
        # makes it, may have no key-usage field)
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return ctx


def _search(c: dict, body: dict) -> dict:
    url = c["url"].rstrip("/") + "/" + c["index"] + "/_search"   # (no query string: a door in front may allow only this)
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": "ApiKey " + c["key"],
                                          "User-Agent": "web-filter-dnslog"})
    # straight to the node (a node on the network, never through a proxy), the certificate verified
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=_ctx(c["ca"])))
    with op.open(req, timeout=TIMEOUT) as r:
        return json.loads(r.read(1 << 20))


def _body(field: str, name: str, dc: str | None, t: int) -> dict:
    f = [{"range": {"@timestamp": {"gte": (t - BEFORE) * 1000, "lte": (t + AFTER) * 1000, "format": "epoch_millis"}}},
         {"term": {field: name}}]
    if dc:
        f.append({"term": {"observer.ip": dc}})
    return {"size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": f, "must_not": [{"term": {"tags": "forwarded"}}]}},
            "aggs": {"ips": {"terms": {"field": "source.ip", "size": SHOW}}, "n": {"cardinality": {"field": "source.ip"}}}}


def query(name: str, dc: str | None, t: int, c: dict | None = None) -> dict | None:
    """Which addresses asked `dc` (any DC when None) for `name` around `t`, most questions first: {"ips": [[ip, count]],
    "total": distinct addresses, "questions", "by": "name" or "domain"}, or None when none did. "*.example.com" asks
    for any name under the domain at once. Raises on errors."""
    from .psl import registrable
    c = c or _conf()
    if name.startswith("*."):
        tries = [("dns.question.registered_domain", registrable(name[2:]) or name[2:])]
    else:
        tries = [("dns.question.name", name)]
        reg = registrable(name)
        if reg and reg != name:
            tries.append(("dns.question.registered_domain", reg))
    for field, value in tries:
        r = _search(c, _body(field, value, dc, t))
        buckets = ((r.get("aggregations") or {}).get("ips") or {}).get("buckets") or []
        if buckets:
            ips = sorted(([str(b["key"]), int(b["doc_count"])] for b in buckets if b.get("key")), key=lambda x: -x[1])
            total = int((((r.get("aggregations") or {}).get("n") or {}).get("value")) or len(ips))
            hits = (r.get("hits") or {}).get("total") or {}
            return {"ips": ips, "total": max(total, len(ips)), "questions": int(hits.get("value", 0) if isinstance(hits, dict) else hits),
                    "by": "name" if field == "dns.question.name" else "domain"}
    return None


def _key(name: str, dc: str | None, t: int) -> tuple:
    return (name, dc or "", int(t) // 60)


def _worker() -> None:
    while True:
        k, t = _q.get()
        try:
            if time.time() - _state["error_at"] < BACKOFF:
                continue
            res = query(k[0], k[1] or None, t)
            with _LOCK:
                _cache[k] = (time.time(), res)
                if len(_cache) > CACHE_MAX:
                    for old in sorted(_cache, key=lambda x: _cache[x][0])[:CACHE_MAX // 5]:
                        _cache.pop(old, None)
            _state["ok_at"], _state["error"] = time.time(), None
        except Exception as x:   # noqa: BLE001 - shown on the settings card; the old wording stays meanwhile
            _state["error"], _state["error_at"] = _why(x), time.time()
        finally:
            _state["calls"] += 1
            with _LOCK:
                _pending.discard(k)


def _why(x: Exception) -> str:
    if isinstance(x, urllib.error.HTTPError):
        return {401: "The API key was refused (401).", 403: "Refused (403): the key may not read that index, or the node does not accept this box's address."}.get(
            x.code, f"Elasticsearch said {x.code}.")
    if isinstance(x, urllib.error.URLError) and isinstance(x.reason, ssl.SSLError):
        return f"The node's certificate could not be verified ({x.reason.reason or x.reason}). Paste its CA certificate."
    if isinstance(x, urllib.error.URLError):
        return f"Could not reach the node: {x.reason}."
    if isinstance(x, TimeoutError):
        return f"No answer within {TIMEOUT:g} s."
    return str(x)[:200]


def _start() -> None:
    if _state["worker"] is None:
        with _LOCK:
            if _state["worker"] is None:
                _state["worker"] = threading.Thread(target=_worker, daemon=True, name="elkdns")
                _state["worker"].start()


def cached(name: str, dc: str | None, t: int, wait: float = 0.0):
    """The answer if known (a dict, or False for "asked, nobody"); else None, the question queued. With wait, waits up
    to that many seconds for it."""
    name = (name or "").lower().rstrip(".")
    if not name or not NAME_RE.match(name) or not on():
        return None
    k = _key(name, dc, t)
    with _LOCK:
        hit = _cache.get(k)
        if hit and time.time() - hit[0] < CACHE_TTL:
            return hit[1] or False
        if k not in _pending and time.time() - _state["error_at"] >= BACKOFF:
            try:
                _q.put_nowait((k, int(t)))
                _pending.add(k)
            except queue.Full:
                return None
    _start()
    end = time.monotonic() + wait
    while time.monotonic() < end:
        time.sleep(0.05)
        with _LOCK:
            hit = _cache.get(k)
            if hit:
                return hit[1] or False
            if k not in _pending:
                return None
    return None


def wanted(a: dict) -> tuple[str, str] | None:
    """(name, DC) when this alert is a DC's lookup whose PC is unknown or only likely; else None."""
    if not a.get("via") or a.get("match") not in ("unknown", "ip", None):
        return None
    name = a.get("qname") or a.get("site") or ""
    try:
        ipaddress.ip_address(name)
        return None   # an address, not a name looked up
    except ValueError:
        pass
    if name and a.get("kind") == "remote":   # a program that asks for many of its servers: any name under its domain
        from .psl import registrable
        name = "*." + (registrable(name.lower().rstrip(".")) or name)
    return (name, a["via"]) if name else None


def apply(a: dict, res: dict, ident) -> bool:
    """Names the alert's device from the DNS log: the address that asked most, the others listed. The DC's own
    questions do not count: when only the DC asked, the alert stays the DC's (False)."""
    rel = relays()
    dc = a.get("via")
    ips = [x for x in res["ips"] if x[0] != dc]
    if not ips:
        return False
    out = []
    for ip, n in ips[:SHOW]:
        x = {"ip": ip, "count": n}
        if ip in rel:
            x["relay"], x["name"] = rel[ip], rel[ip]
        elif ident is not None:
            x["name"] = ident.admin_name(ip) or ident.auto_name(ip)
            who = getattr(ident, "user", None)
            x["user"] = who(ip) if who else None
        out.append(x)
    top = out[0]
    a["match"], a["device"] = "dnslog", top["ip"]
    a["name"], a["user"] = top.get("name"), top.get("user")
    a["dnslog"], a["dnslog_by"] = out, res["by"]
    a["dnslog_total"] = max(len(ips), res["total"] - (len(ips) < len(res["ips"])))
    if top.get("relay"):
        a["relay"] = top["relay"]
    return True


def enrich(rows: list[dict], ident, wait: float = 0.0) -> int:
    """Fills in the PC from the DNS log on every row that wants it and is known (waiting up to `wait` seconds in all).
    Returns how many rows were named."""
    if not on():
        return 0
    end = time.monotonic() + wait
    named = 0
    for a in rows:
        w = wanted(a)
        if not w:
            continue
        res = cached(w[0], w[1], int(a.get("last") or a.get("t") or 0), max(0.0, end - time.monotonic()))
        if res and apply(a, res, ident):
            named += 1
    return named


def reset() -> None:
    with _LOCK:
        _cache.clear()
        _pending.clear()
    _state.update(error=None, error_at=0.0, conf=None)


# ---- settings ----
class Relay(BaseModel):
    ip: str = Field(max_length=45)
    label: str = Field("", max_length=60)


class Settings(BaseModel):
    enabled: bool = False
    url: str = Field("", max_length=200)
    key: str | None = Field(None, max_length=400)    # None: keep the saved one
    ca: str = Field("", max_length=20000)
    index: str = Field("logs-dnsquery-*", max_length=100)
    relays: list[Relay] = Field(default_factory=list, max_length=50)


def _public(d: dict) -> dict:
    s = settings(d)
    return {**{k: v for k, v in s.items() if k != "key"}, "key_set": bool(s["key"]),
            "status": {"error": _state["error"], "error_at": int(_state["error_at"]) or None,
                       "ok_at": int(_state["ok_at"]) or None, "calls": _state["calls"]}}


@router.get("")
def get_settings(user: str = Depends(admin_user)):
    return _public(_load())


@router.put("")
def put_settings(body: Settings, user: str = Depends(admin_user)):
    old = _load()
    url = body.url.strip()
    if url and not URL_RE.match(url):
        raise HTTPException(422, "The address must start with https:// (for example https://elk.example.com:9200).")
    if not INDEX_RE.match(body.index.strip()):
        raise HTTPException(422, "Not an index name or pattern.")
    key = old.get("key", "") if body.key is None else body.key.strip()
    if key and not re.fullmatch(r"[A-Za-z0-9+/=_\-:]{8,400}", key):
        raise HTTPException(422, "That does not look like an API key (the encoded value).")
    ca = body.ca.strip()
    if ca:
        try:
            _ctx(ca)
        except (ssl.SSLError, ValueError):
            raise HTTPException(422, "That is not a certificate in PEM form (-----BEGIN CERTIFICATE-----).")
    rel = []
    for r in body.relays:
        try:
            ip = str(ipaddress.ip_address(r.ip.strip()))
        except ValueError:
            raise HTTPException(422, f"Not an address: {r.ip}")
        rel.append({"ip": ip, "label": " ".join(r.label.split()) or "DNS relay"})
    if body.enabled and not (url and key):
        raise HTTPException(422, "Turning it on needs the address and an API key.")
    d = {"enabled": body.enabled, "url": url, "key": key, "ca": ca, "index": body.index.strip(), "relays": rel}
    os.makedirs(os.path.dirname(FILE), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(FILE), prefix=".elkdns-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, FILE)
    reset()
    audit(user, "elk-dns-log", enabled=body.enabled, url=url, index=d["index"], key_changed=key != old.get("key", ""),
          ca=bool(ca), relays=len(rel))
    return _public(d)


class Test(BaseModel):
    name: str = Field("", max_length=253)


@router.post("/test")
def test(body: Test, user: str = Depends(admin_user)):
    """One question to the node: how many DNS questions it has from the last 5 minutes (and, given a name, who
    asked for it)."""
    c = settings()
    if not (c["url"] and c["key"]):
        raise HTTPException(422, "Save the address and an API key first.")
    now = int(time.time())
    try:
        r = _search(c, {"size": 0, "track_total_hits": True,
                        "query": {"range": {"@timestamp": {"gte": (now - 300) * 1000, "format": "epoch_millis"}}},
                        "aggs": {"dcs": {"terms": {"field": "observer.ip", "size": 10}}}})
        hits = (r.get("hits") or {}).get("total") or {}
        out = {"ok": True, "questions": int(hits.get("value", 0) if isinstance(hits, dict) else hits),
               "dcs": [{"ip": b["key"], "count": b["doc_count"]} for b in ((r.get("aggregations") or {}).get("dcs") or {}).get("buckets", [])]}
        n = body.name.strip().lower().rstrip(".")
        if n:
            if not NAME_RE.match(n):
                raise HTTPException(422, "Not a name.")
            res = query(n, None, now - AFTER, c)
            out["name"] = {"name": n, "ips": (res or {}).get("ips", []), "total": (res or {}).get("total", 0)}
    except HTTPException:
        raise
    except Exception as x:   # noqa: BLE001 - said on the card
        return {"ok": False, "error": _why(x)}
    _state.update(ok_at=time.time(), error=None)
    return out
