"""The phone app: an administrator's phone gets a notification for each new access request and answers it there
(Allow, Allow for a while, Decline), with the buttons on the notification itself.

It is the box's own web page installed as an app (a PWA: /phone, webui/static/phone/), not one from a store:
- Setting up: Settings, Phone app shows a QR code (a one-time code, 10 minutes) for a signed-in administrator; the
  phone opens it and gets its own key (only a SHA-256 of it is kept here). The phone then acts for that administrator,
  for requests only. A phone can be removed here at any time (a lost phone).
- Notifications: Web Push (the browser's own push service, for Chrome on Android Google's). The box sends an EMPTY
  push signed with its own key (VAPID, RFC 8292): no site, no name, nothing about the request goes through Google.
  The phone then asks the box what is new and shows it. So the phone must reach the box: in the office (Wi-Fi), on
  the VPN, or (Settings, Phone app, off unless ticked) through the away port with its own key (away.py).
- Needs a certificate phones trust for the box's name (Status, Certificate): browsers only run such apps over HTTPS.

The away listener is its own small process that may write only its own folder: there it reads the list the main
process keeps (VIEW, the same answer as GET /api/phone/requests) and leaves answers in ANSWERS, which the main process
carries out within two seconds (checking the phone again first).

Phones: STATE_DIR/phones.json (written under a lock: the away listener reads it too). The push key: STATE_DIR/vapid.pem.
"""
import base64
import fcntl
import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit, role_of

router = APIRouter(prefix="/api/phone")
PHONES = os.path.join(STATE_DIR, "phones.json")
VAPID = os.path.join(STATE_DIR, "vapid.pem")
CONF = os.path.join(STATE_DIR, "phone.json")
VIEW = os.path.join(STATE_DIR, "phone-view.json")
ANSWERS = os.path.join(STATE_DIR, "phone-answers")
PAIR_SECS = 600
WATCH_EVERY = float(os.environ.get("WSA_PHONE_EVERY", "10"))
MAX_PHONES = 50
_pairs: dict = {}          # one-time code -> {user, exp}
_lock = threading.Lock()
_cache: dict = {"key": None, "data": {}}
_state: dict = {"seen": None, "last_push": 0.0, "view": None}
_errors: dict = {}         # request id -> why an answer sent through the away port could not be carried out


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


# ---- settings ----
def conf() -> dict:
    try:
        with open(CONF) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def assistant_on() -> bool:
    """Phones may ask the Assistant (Settings, Phone app; off unless ticked). Never through the away port."""
    return conf().get("assistant") is True


def away_on() -> bool:
    """Phones may also answer through the away port (away.py)."""
    return conf().get("away") is True


# ---- phones ----
def phones() -> dict:
    """{id: {name, user, key (sha-256), created, last, push: {endpoint}}}"""
    try:
        st = os.stat(PHONES)
    except OSError:
        return {}
    k = (st.st_mtime_ns, st.st_size)
    if _cache["key"] != k:
        try:
            with open(PHONES) as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = {}
        _cache.update(key=k, data=data if isinstance(data, dict) else {})
    return _cache["data"]


def _change(fn):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(PHONES + ".lock", "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        try:
            with open(PHONES) as f:
                data = json.load(f)
            if not isinstance(data, dict):
                data = {}
        except (OSError, ValueError):
            data = {}
        out = fn(data)
        fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".phones-")
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, PHONES)
        return out


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def phone_of(request: Request) -> tuple[str, dict]:
    """The phone sending this (header X-WSA-Phone: id.key), still allowed: its administrator still has a role."""
    raw = request.headers.get("x-wsa-phone", "")
    pid, _, key = raw.partition(".")
    p = phones().get(pid) if pid and key else None
    if not p or not secrets.compare_digest(_hash(key), p.get("key", "")):
        raise HTTPException(401, "This phone is not set up (or was removed): scan the QR code again.")
    if role_of(p["user"]) not in ("admin", "viewer"):
        raise HTTPException(403, "The account this phone answers for may not answer requests any more.")
    now = time.time()
    if now - p.get("last", 0) > 300:
        def seen(data):
            if pid in data:
                data[pid]["last"] = int(now)
        _change(seen)
    return pid, p


# the phone's own part (its own key, or a one-time code): open from every network, also when Settings, Web interface
# lets only some networks open the web interface (the office Wi-Fi often is not one of them)
OPEN_PATHS = {"/api/phone/pair", "/api/phone/me", "/api/phone/push", "/api/phone/requests", "/api/phone/act",
              "/api/phone/alerts", "/api/phone/ask"}


def open_path(path: str) -> bool:
    return (path == "/phone" or path.startswith("/phone/") or path in OPEN_PATHS
            or (path.startswith("/api/phone/requests/") and path.count("/") == 4)
            or (path.startswith("/api/phone/ask/") and path.count("/") == 4))


# ---- the push key (VAPID) and sending ----
def _vapid():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    if not os.path.exists(VAPID):
        os.makedirs(STATE_DIR, exist_ok=True)
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        fd = os.open(VAPID + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        os.replace(VAPID + ".new", VAPID)
    with open(VAPID, "rb") as f:
        return serialization.load_pem_private_key(f.read(), None)


def vapid_public() -> str:
    from cryptography.hazmat.primitives import serialization
    pub = _vapid().public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return b64u(pub)


def _jwt(aud: str, sub: str) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    head = b64u(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
    body = b64u(json.dumps({"aud": aud, "exp": int(time.time()) + 12 * 3600, "sub": sub}, separators=(",", ":")).encode())
    r, s = decode_dss_signature(_vapid().sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
    return f"{head}.{body}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


PUSH_HOST = re.compile(r"^https://[A-Za-z0-9.-]+(:\d+)?/")
ORIGIN = re.compile(r"https://[A-Za-z0-9.-]{1,253}(:\d{1,5})?")


def send(pid: str, p: dict) -> str:
    """One empty push to one phone: "sent", "gone" (the phone dropped it: forgotten here) or "failed"."""
    ep = (p.get("push") or {}).get("endpoint", "")
    if not PUSH_HOST.match(ep):
        return "failed"
    u = urllib.parse.urlsplit(ep)
    from .extension import _load as ext_conf
    sub = ext_conf().get("box") or "mailto:webfilter@example.invalid"
    try:
        req = urllib.request.Request(ep, data=b"", method="POST", headers={
            "Authorization": f"vapid t={_jwt(f'{u.scheme}://{u.netloc}', sub)}, k={vapid_public()}",
            "TTL": "3600", "Urgency": "high", "Content-Length": "0"})
        with urllib.request.urlopen(req, timeout=10) as r:
            ok = 200 <= r.status < 300
    except urllib.error.HTTPError as e:
        if e.code in (404, 410):
            def drop(data):
                if pid in data:
                    data[pid].pop("push", None)
            _change(drop)
            return "gone"
        return "failed"
    except (OSError, ValueError):
        return "failed"
    return "sent" if ok else "failed"


def push_all() -> int:  # (tests, and the Test button's neighbour)
    n = 0
    for pid, p in list(phones().items()):
        if p.get("push") and send(pid, p) == "sent":
            n += 1
    return n


ALERT_LEVELS = ("critical", "serious", "warning")
_feed_cache: dict = {"t": 0.0, "feed": None}


def level_of(p: dict) -> str:
    """Which alerts this phone hears about: off, critical, serious (and critical) or warning (and up)."""
    lv = p.get("alerts", "critical")
    return lv if lv in ALERT_LEVELS or lv == "off" else "critical"


def _wants(p: dict, a: dict) -> bool:
    lv = level_of(p)
    return lv != "off" and a.get("level") in ALERT_LEVELS and ALERT_LEVELS.index(a["level"]) <= ALERT_LEVELS.index(lv)


def feed() -> dict:
    """The wall screen's alerts (what email and webhook alerts send too), at most ten seconds old."""
    now = time.time()
    if _feed_cache["feed"] is None or now - _feed_cache["t"] > 10:
        from . import wall
        _feed_cache.update(t=now, feed=wall.feed())
    return _feed_cache["feed"]


def _alerts() -> list[dict]:
    """The alerts for phones (not the access requests: those have their own list)."""
    return [a for a in feed()["alerts"] if a.get("kind") != "request" and a.get("level") in ALERT_LEVELS]


def check_new() -> bool:
    """New pending requests or alerts since the last look: tell the phones that want them."""
    from .requests import collect
    pending = {x["id"] for x in collect() if x.get("status") == "pending"}
    want_alerts = any(level_of(p) != "off" for p in phones().values() if p.get("push"))
    current = {a["id"]: a for a in _alerts()} if want_alerts else {}
    seen, aseen = _state["seen"], _state.get("aseen")
    _state["seen"], _state["aseen"] = pending, set(current)
    new_req = bool(seen is not None and pending - seen)
    new_alerts = [current[i] for i in set(current) - aseen] if aseen is not None else []
    # (the first look after a start only remembers: no burst of old ones)
    sent = False
    for pid, p in list(phones().items()):
        if p.get("push") and (new_req or any(_wants(p, a) for a in new_alerts)):
            send(pid, p)
            sent = True
    if sent:
        _state["last_push"] = time.time()
    return sent


def write_view() -> None:
    """The list for phones answering through the away port (that process cannot read the requests itself)."""
    v = json.dumps(view(), sort_keys=True)
    if v == _state["view"]:
        return
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".phone-view-")
    with os.fdopen(fd, "w") as f:
        f.write(v)
    os.chmod(tmp, 0o600)
    os.replace(tmp, VIEW)
    _state["view"] = v


def drain() -> int:
    """Carry out the answers phones left through the away port."""
    try:
        names = sorted(n for n in os.listdir(ANSWERS) if n.endswith(".json") and not n.startswith("."))
    except OSError:
        return 0
    n = 0
    for name in names[:50]:
        path = os.path.join(ANSWERS, name)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as f:
                a = json.loads(f.read(4096) or b"{}")
            os.unlink(path)
            p = phones().get(a.get("pid", ""))
            if not p or time.time() - a.get("t", 0) > 600:   # removed since, or left there too long
                continue
            if role_of(p["user"]) not in ("admin", "viewer"):
                continue
            if a.get("type") == "act":
                act(Act(id=a["aid"], action=a["action"]), p)
            else:
                apply(a["rid"], Answer(**{k: a.get(k, "") for k in ("decision", "span", "note")}), p)
            n += 1
        except HTTPException as e:
            _errors[str(a.get("rid") or a.get("aid") or "")[:400]] = str(e.detail)
        except (OSError, ValueError, KeyError, TypeError):
            try:
                os.unlink(path)
            except OSError:
                pass
    return n


def start() -> None:
    def loop():
        tick = 0
        while True:
            try:
                drain()
                if tick % max(1, int(WATCH_EVERY / 2)) == 0:
                    if any(p.get("push") for p in phones().values()):
                        check_new()
                    else:
                        _state["seen"] = None
                    if away_on() and phones():
                        write_view()
            except Exception:  # noqa: BLE001 (keep watching)
                pass
            tick += 1
            time.sleep(2)
    threading.Thread(target=loop, daemon=True, name="phone-push").start()


# ---- setting a phone up (from Settings, signed in) ----
@router.post("/pairs")
def new_pair(user: str = Depends(admin_user)):
    """A one-time code for the QR code: the phone that opens it within 10 minutes acts for this administrator."""
    if len(phones()) >= MAX_PHONES:
        raise HTTPException(507, f"At most {MAX_PHONES} phones: remove one first.")
    code = secrets.token_urlsafe(18)
    now = time.time()
    with _lock:
        for c in [c for c, v in _pairs.items() if v["exp"] < now]:
            del _pairs[c]
        _pairs[code] = {"user": user, "exp": now + PAIR_SECS}
    return {"code": code, "expires": int(now + PAIR_SECS)}


class Pair(BaseModel):
    code: str = Field(max_length=64)
    name: str = Field("", max_length=60)


_tries: list = []


@router.post("/pair")
def pair(body: Pair, request: Request):
    now = time.time()
    _tries[:] = [t for t in _tries if t > now - 60]
    if len(_tries) >= 20:
        raise HTTPException(429, "Too many tries, wait a minute.")
    _tries.append(now)
    with _lock:
        p = _pairs.pop(body.code, None)
    if not p or p["exp"] < now:
        raise HTTPException(403, "This QR code was used already or is too old: make a new one in Settings, Phone app.")
    pid, key = secrets.token_hex(6), secrets.token_urlsafe(32)
    name = " ".join(body.name.split())[:60] or "Phone"

    origin = request.headers.get("origin", "")   # (the office address it was set up at: see away_origins)
    if not ORIGIN.fullmatch(origin):
        origin = ""

    def add(data):
        data[pid] = {"name": name, "user": p["user"], "key": _hash(key), "created": int(now), "last": int(now),
                     "origin": origin}
    _change(add)
    audit(p["user"], "phone-added", phone=name)
    return {"id": pid, "key": f"{pid}.{key}", "user": p["user"], "name": name, "vapid": vapid_public()}


# ---- what the phone asks for ----
@router.get("/me")
def me(request: Request):
    pid, p = phone_of(request)
    from .extension import _load as ext_conf
    return {"id": pid, "user": p["user"], "name": p["name"], "vapid": vapid_public(), "push": bool(p.get("push")),
            "alerts": level_of(p), "admin": role_of(p["user"]) == "admin", "assistant": assistant_on(),
            "away": (ext_conf().get("away") or "") if away_on() else ""}


class Sub(BaseModel):
    endpoint: str = Field(max_length=1000)


@router.put("/push")
def set_push(body: Sub, request: Request):
    pid, _ = phone_of(request)
    if body.endpoint and not PUSH_HOST.match(body.endpoint):
        raise HTTPException(422, "Not a push address.")

    def put(data):
        if body.endpoint:
            data[pid]["push"] = {"endpoint": body.endpoint}
        else:
            data[pid].pop("push", None)
    _change(put)
    return {"ok": True}


def _row(x: dict, names) -> dict:
    return {k: x.get(k) for k in ("id", "t", "site", "category", "group", "who", "why", "status", "by", "decided",
                                  "allowed_for", "until", "away")} | {"device": names(x.get("client"))}


def view() -> dict:
    from .devices import Ident
    from .requests import collect
    ident = Ident()

    def names(ip):
        return (ident.admin_name(ip) or ident.auto_name(ip) or ip) if ip else None
    items = collect()
    pending = [_row(x, names) for x in reversed(items) if x["status"] == "pending"]
    done = [_row(x, names) for x in reversed(items) if x["status"] != "pending"][:10]
    try:
        al = [_alert_row(a, names) for a in _alerts()]
    except Exception as e:  # noqa: BLE001 (the requests still show)
        print(f"phone: alerts: {e}", flush=True)
        al = []
    ids = {x["id"] for x in pending} | {a["id"] for a in al}
    for rid in [r for r in _errors if r not in ids]:
        del _errors[rid]
    return {"pending": pending, "done": done, "alerts": al, "errors": dict(_errors)}


def _alert_row(a: dict, names) -> dict:
    from .alerts import describe
    from . import quarantine
    acts = []
    dev = a.get("device") if not a.get("box") else None
    if dev and quarantine.load()["group"] and not a.get("waiting"):
        acts.append("quarantine")
    stopped = a.get("kind") in ("security", "adult", "bypass", "blocked", "download", "virus") and not (
        a.get("audit") or a.get("monitored") or a.get("continued"))   # (blocked already: nothing to add)
    if a.get("site") and not a.get("box") and not stopped and a.get("kind") not in (
            "new_device", "first_vpn", "remote", "ids", "search"):
        acts.append("block")
    if not a.get("box"):
        acts.append("handled")
    return {"id": a["id"], "level": a["level"], "kind": a.get("kind"), "text": describe(a), "last": a.get("last"),
            "first": a.get("first"), "device": dev, "name": names(dev) if dev else None, "site": a.get("site"),
            "box": bool(a.get("box")), "actions": acts}


def for_phone(v: dict, p: dict) -> dict:
    """The list as one phone sees it: the alerts it asked for (Notifications on the phone)."""
    return {**v, "alerts": [a for a in v.get("alerts", []) if _wants(p, a)], "level": level_of(p),
            "admin": role_of(p["user"]) == "admin"}


@router.get("/requests")
def get_requests(request: Request):
    _, p = phone_of(request)
    return for_phone(view(), p)


class Level(BaseModel):
    level: str = Field(pattern="^(off|critical|serious|warning)$")


@router.put("/alerts")
def set_level(body: Level, request: Request):
    pid, _ = phone_of(request)

    def put(data):
        data[pid]["alerts"] = body.level
    _change(put)
    return {"level": body.level}


class Act(BaseModel):
    id: str = Field(max_length=400)
    action: str = Field(pattern="^(quarantine|block|handled)$")


def act(body: Act, p: dict) -> dict:
    """Quarantine the device, block the site for everyone, or mark the alert handled (for every screen)."""
    if role_of(p["user"]) != "admin":
        raise HTTPException(403, "Only administrators can do that.")
    _feed_cache["feed"] = None
    a = next((x for x in _alerts() if x["id"] == body.id), None)
    if not a:
        raise HTTPException(404, "That alert is gone (handled, or not seen again for a while).")
    who = p["user"] + " (phone)"
    _errors.pop(body.id, None)
    if body.action == "quarantine":
        if not a.get("device") or a.get("box"):
            raise HTTPException(422, "This alert is not about one device.")
        from . import quarantine
        group = quarantine.hold(a["device"], who)
        out = {"done": f"{a.get('name') or a['device']} now waits in {group} until it is let in (Devices page)."}
    elif body.action == "block":
        if not a.get("site") or a.get("box"):
            raise HTTPException(422, "This alert is not about one site.")
        from . import policy
        site, n = policy.block_site(a["site"], who)
        out = {"done": f"{site} is blocked for every group" if n else f"{site} was blocked for every group already"}
    else:
        if a.get("box"):
            raise HTTPException(422, "Problems with the box stay until they are fixed.")
        from . import wall
        with wall._LOCK:
            d = wall.load()
            d["handled"][body.id] = int(time.time())
            wall.save(d)
        wall._audit(who, "alert-handled", alert=body.id)
        out = {"done": "Marked handled"}
    _feed_cache["feed"] = None
    return out


@router.post("/act")
def post_act(body: Act, request: Request):
    _, p = phone_of(request)
    return act(body, p)


class Answer(BaseModel):
    decision: str = Field(pattern="^(allow|decline)$")
    span: str = Field("", max_length=8)
    note: str = Field("", max_length=300)


def apply(rid: str, body: Answer, p: dict) -> dict:
    from . import requests as rq
    _errors.pop(rid, None)
    return rq.decide(rid, rq.Decision(decision=body.decision, span=body.span, note=body.note),
                     user=p["user"] + " (phone)")


@router.post("/requests/{rid}")
def answer(rid: str, body: Answer, request: Request):
    _, p = phone_of(request)
    return apply(rid, body, p)


# ---- the Assistant (assistant.py), on the office network or the VPN only: the away listener has no such path ----
def _assistant(request: Request) -> tuple[str, dict]:
    pid, p = phone_of(request)
    if not assistant_on():
        raise HTTPException(403, "Asking the Assistant from a phone is turned off (Settings, Phone app).")
    return pid, p


@router.post("/ask")
def phone_ask(request: Request, body: dict):
    from . import assistant
    _, p = _assistant(request)
    try:
        q = assistant.Ask.model_validate(body)
    except Exception:  # noqa: BLE001
        raise HTTPException(422, "Ask a question (up to 2,000 characters).")
    return assistant.start(q, p["user"], via="phone: " + str(p.get("name") or "")[:60])


@router.get("/ask/{jid}")
def phone_job(jid: str, request: Request):
    from . import assistant
    _, p = _assistant(request)
    return assistant.job_for(jid, p["user"])


# ---- through the away port (away.py, only with Settings, Phone app, "Answer away from the office" ticked) ----
def away_requests(request: Request) -> dict:
    _, p = phone_of(request)
    try:
        with open(VIEW) as f:
            return for_phone(json.load(f), p)
    except (OSError, ValueError):
        return {"pending": [], "done": [], "alerts": [], "errors": {}, "level": level_of(p),
                "admin": role_of(p["user"]) == "admin"}


RID = re.compile(r"[A-Za-z0-9_-]{1,40}")


def _leave(rec: dict) -> dict:
    os.makedirs(ANSWERS, mode=0o700, exist_ok=True)
    if len(os.listdir(ANSWERS)) >= 200:
        raise HTTPException(429, "Too many answers waiting, try again in a minute.")
    fd, tmp = tempfile.mkstemp(dir=ANSWERS, prefix=".a-")
    with os.fdopen(fd, "w") as f:
        json.dump({**rec, "t": int(time.time())}, f)
    os.replace(tmp, os.path.join(ANSWERS, f"{int(time.time() * 1000)}-{secrets.token_hex(4)}.json"))
    return {"queued": True}


def away_answer(rid: str, body: Answer, request: Request) -> dict:
    pid, _ = phone_of(request)
    if not RID.fullmatch(rid):
        raise HTTPException(404, "No such request.")
    return _leave({"pid": pid, "rid": rid, **body.model_dump()})


def away_act(body: Act, request: Request) -> dict:
    pid, p = phone_of(request)
    if role_of(p["user"]) != "admin":
        raise HTTPException(403, "Only administrators can do that.")
    return _leave({"pid": pid, "type": "act", "aid": body.id, "action": body.action})


def away_origins() -> set:
    """The office addresses the phone app may be opened from: the box's address and those phones were set up at."""
    from .extension import _load as ext_conf
    out = {p.get("origin") for p in phones().values() if p.get("origin")}
    if ext_conf().get("box"):
        out.add(ext_conf()["box"].rstrip("/"))
    return out


# ---- Settings, Phone app ----
@router.get("/phones")
def list_phones(user: str = Depends(admin_user)):
    out = [{"id": i, "name": p.get("name"), "user": p.get("user"), "created": p.get("created"), "last": p.get("last"),
            "push": bool(p.get("push"))} for i, p in phones().items()]
    from .extension import _load as ext_conf
    return {"phones": sorted(out, key=lambda x: -(x["last"] or 0)), "away": away_on(), "assistant": assistant_on(),
            "away_address": ext_conf().get("away", ""), "box": ext_conf().get("box", "")}


@router.delete("/phones/{pid}")
def remove_phone(pid: str, user: str = Depends(admin_user)):
    def rm(data):
        if pid not in data:
            raise HTTPException(404, "No such phone.")
        return data.pop(pid)
    p = _change(rm)
    audit(user, "phone-removed", phone=p.get("name"), owner=p.get("user"))
    return {"ok": True}


@router.post("/phones/{pid}/test")
def test_push(pid: str, user: str = Depends(admin_user)):
    p = phones().get(pid)
    if not p:
        raise HTTPException(404, "No such phone.")
    if not p.get("push"):
        raise HTTPException(409, "Notifications are not turned on on that phone yet (open the app on it).")
    return {"result": send(pid, p)}


class Settings(BaseModel):
    away: bool | None = None
    assistant: bool | None = None


@router.put("/settings")
def put_settings(body: Settings, user: str = Depends(admin_user)):
    d = conf()
    if body.assistant is not None and body.assistant != (d.get("assistant") is True):
        d["assistant"] = body.assistant
        audit(user, "phone-assistant-on" if body.assistant else "phone-assistant-off")
    if body.away is None:
        _write_conf(d)
        return {"away": d.get("away") is True, "assistant": d.get("assistant") is True}
    d["away"] = body.away
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".phone-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, CONF)
    audit(user, "phone-away-on" if body.away else "phone-away-off")
    return {"away": body.away, "assistant": d.get("assistant") is True}


def _write_conf(d: dict) -> None:
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".phone-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, CONF)
