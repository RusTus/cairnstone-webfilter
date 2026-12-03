"""Several sites, one policy: box-to-box sync, no cloud.

One box makes a join code (its address, the SHA-256 of its public key, a one-time secret); another box pastes it,
connects to the first one pinned to that key, and both then share one document:
  {counter, t, by, box, token, members: [{id, name, url, pin}], groups: [policy groups without "subnets"]}
The latest change wins (time of the change, then counter, then box id; a box's new change is always later than the
version it had). A change on any box (Policy page) is pushed to the others right away. Every box also pulls from
the others every minute, and every 10 s while one of them is unreachable, so a box that was offline or cut off gets
the change as soon as it can be reached again, from either side.
Per-site parts stay local: which subnets a group covers, the mode (audit/warn/block), the box's certificate.
Device names given by MAC address are shared ("devices": {mac: name}); names given by IP address stay local.
Box-to-box calls use the shared token over HTTPS pinned to each member's public key; removing a box changes the
token (the old one still works for 7 days for boxes that were offline, never for the removed box). A box that
was offline longer than that is sent the new document using the token it still has (never to the removed box).
"""
import base64
import copy
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import tempfile
import threading
import time
import urllib.parse

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field

from .auth import STATE_DIR, current_user

STATE = os.environ.get("WSA_SYNC_STATE", os.path.join(STATE_DIR, "sync.json"))
EVERY = float(os.environ.get("WSA_SYNC_EVERY", "60"))
RETRY = min(EVERY, float(os.environ.get("WSA_SYNC_RETRY", "10")))
BOX_NAME = os.environ.get("WSA_BOX_NAME") or socket.gethostname()
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
CODE_TTL = 3600
PREV_TOKEN_DAYS = 7
URL = re.compile(r"https://([A-Za-z0-9.\-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(:\d{1,5})?")
PIN = re.compile(r"[0-9A-F]{64}")
CODE_PREFIX = "join1."

router = APIRouter(prefix="/api/sync")
_LOCK = threading.RLock()
_wake = threading.Event()


# ---- state ----
def _load() -> dict:
    try:
        with open(STATE) as f:
            s = json.load(f)
    except (OSError, ValueError):
        s = {}
    s.setdefault("id", secrets.token_hex(8))
    s.setdefault("url", "")
    s.setdefault("doc", None)
    s.setdefault("joins", [])
    s.setdefault("peers", {})
    s.setdefault("old_tokens", [])
    return s


def _save(s: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(STATE)), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(STATE)))
    with os.fdopen(fd, "w") as f:
        json.dump(s, f, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE)


def _audit(user: str, what: dict) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": "sync", **what}) + "\n")
    except OSError:
        pass


def joined() -> bool:
    with _LOCK:
        return bool(_load()["doc"])


def _key(doc: dict) -> tuple:
    return (doc.get("t", 0), doc.get("counter", 0), doc.get("box", ""))


def _me(s: dict) -> dict:
    from .certs import pin
    return {"id": s["id"], "name": BOX_NAME, "url": s["url"], "pin": pin() or ""}


# ---- policy <-> shared groups ----
def local_groups() -> list[dict]:
    from . import policy
    cfg, _ = policy._read()
    return [{k: v for k, v in policy._group_out(g).items() if k != "subnets"} for g in cfg.get("group", [])]


def local_devices() -> dict[str, str]:
    """Device names given by MAC address (shared: a laptop keeps its MAC at every site). Names given by IP address
    stay local, as an address means different devices at different sites."""
    from .devices import MAC_RE, load_saved
    return {k: v for k, v in load_saved().items() if MAC_RE.match(k)}


def _apply_devices(doc: dict) -> bool:
    """Make this box's MAC-address names the shared ones. A document from an older box without names: no change."""
    from . import devices
    if not isinstance(doc.get("devices"), dict):
        return False
    with devices._LOCK:
        saved = devices.load_saved()
        new = {**{k: v for k, v in saved.items() if not devices.MAC_RE.match(k)}, **doc["devices"]}
        if new == saved:
            return False
        devices._save_names(new)
    return True


def _apply(doc: dict, who: str) -> str | None:
    """Put the shared groups into filter.toml, keeping this site's subnets. Returns an error, or None."""
    from . import policy, users
    try:
        if _apply_devices(doc):
            _audit(who, {"what": "device names from another site", "count": len(doc["devices"])})
        with policy._LOCK:
            cfg, _ = policy._read()
            old = {g.get("name", "").lower(): g for g in cfg.get("group", [])}
            new = []
            for sg in doc["groups"]:
                o = old.get(sg["name"].lower(), {})
                extra = {k: v for k, v in o.items() if k not in policy.GROUP_KEYS}
                new.append({**extra, **{k: v for k, v in sg.items() if k in policy.GROUP_KEYS and k != "subnets"},
                            "subnets": o.get("subnets", [])})
            if [policy._group_out(g) for g in new] == [policy._group_out(g) for g in cfg.get("group", [])]:
                return None
            cfg["group"] = new
            policy._write(cfg)
        users.write_assign()
        _audit(who, {"what": "policy from another site", "counter": doc.get("counter"), "box": doc.get("box")})
        return None
    except HTTPException as e:
        return str(e.detail)
    except Exception as e:  # noqa: BLE001 - shown on the Sites page
        return str(e)


# ---- pinned HTTPS client ----
class PinMismatch(Exception):
    pass


def _call(url: str, pin: str, method: str, path: str, body=None, token: str = "", box: str = "", timeout: float = 15):
    """HTTPS to another box. Its certificate is checked by its public key (pinned) before anything is sent."""
    from .certs import key_pin
    u = urllib.parse.urlsplit(url)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # Trust comes from the pin below, checked on every connection before the request is sent.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)
        if not der or not hmac.compare_digest(key_pin(der), pin):
            raise PinMismatch("the other box's certificate key does not match (was its certificate changed?)")
        data = json.dumps(body).encode() if body is not None else None
        h = {"Content-Type": "application/json", "X-Box-Id": box}
        if token:
            h["Authorization"] = "Bearer " + token
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        raw = r.read(4_000_000)
        try:
            out = json.loads(raw or b"null")
        except ValueError:
            out = None
        return r.status, out
    finally:
        conn.close()


def _peer(s: dict, mid: str, ok: bool, err: str = "", has: dict | None = None) -> None:
    p = s["peers"].setdefault(mid, {})
    if has:
        p["has"] = list(_key(has))
    p["last_try"] = int(time.time())
    if ok:
        p["last_ok"] = p["last_try"]
        p.pop("error", None)
    else:
        p["error"] = err[:300]


def _push(doc: dict, token: str, to: list[dict], me: str) -> None:
    with _LOCK:
        old = [t for t in _load()["old_tokens"] if t != token]
    for m in to:
        try:
            for tok in [token, *reversed(old)]:
                st, r = _call(m["url"], m["pin"], "POST", "/api/sync/doc", doc, tok, me)
                if not (st == 401 and isinstance(r, dict) and r.get("detail") == "wrong token"):
                    break           # 401 "wrong token": it was offline when the token changed; try the older ones
            detail = r.get("detail", "") if isinstance(r, dict) else ""
            ok, err = st == 200, "" if st == 200 else f"refused ({st}): {detail}"
        except (OSError, PinMismatch, http.client.HTTPException) as e:
            ok, err = False, str(e)
        with _LOCK:
            s = _load()
            _peer(s, m["id"], ok, err, doc if ok else None)
            _save(s)


def _publish(s: dict, doc: dict, user: str, token: str | None = None) -> dict:
    """Make doc the newest version (from this box) and send it to the other members. s is saved here."""
    doc["counter"] = max(doc.get("counter", 0), (s["doc"] or {}).get("counter", 0)) + 1
    doc["t"] = max(time.time(), (s["doc"] or {}).get("t", 0) + 0.001)   # later than what this box had
    doc["by"] = user
    doc["box"] = s["id"]
    send_token = token or doc["token"]
    s["doc"] = doc
    _save(s)
    to = [m for m in doc["members"] if m["id"] != s["id"]]   # a removed box is not sent the new token
    threading.Thread(target=_push, args=(copy.deepcopy(doc), send_token, to, s["id"]), daemon=True).start()
    return doc


def on_local_change(user: str) -> None:
    """Called after a policy save on this box."""
    with _LOCK:
        s = _load()
        if not s["doc"]:
            return
        doc = copy.deepcopy(s["doc"])
        doc["groups"] = local_groups()
        _publish(s, doc, user)


def on_device_names_change(user: str) -> None:
    """Called after a device is named on this box."""
    with _LOCK:
        s = _load()
        if not s["doc"]:
            return
        doc = copy.deepcopy(s["doc"])
        doc["devices"] = local_devices()
        if doc["devices"] == s["doc"].get("devices"):
            return
        _publish(s, doc, user)


def _receive(doc: dict, via: str) -> dict:
    """A document from another box (pushed or pulled). Adopt it when newer."""
    with _LOCK:
        s = _load()
        if not s["doc"] or _key(doc) <= _key(s["doc"]):
            return s["doc"]
        if s["id"] not in {m["id"] for m in doc.get("members", [])}:
            s["doc"] = None
            s["error"] = "This box was removed from the sites group by another box."
            _save(s)
            _audit("sync", {"what": "removed by another box", "box": doc.get("box")})
            return doc
        if len(doc["members"]) == 1:   # the others left or were removed: the group is over
            s["doc"] = None
            _save(s)
            return doc
        old = s["doc"]["token"]
        if doc["token"] != old:        # a box was removed: members that were offline still use the old token
            s["prev_token"] = {"token": old, "until": time.time() + PREV_TOKEN_DAYS * 86400}
            s["old_tokens"] = [*s["old_tokens"], old][-10:]
        s["doc"] = doc
        _save(s)
    err = _apply(doc, f"{doc.get('by', '?')} (at another site)")
    with _LOCK:
        s = _load()
        if err:
            s["error"] = "Could not use the shared policy here: " + err
        else:
            s.pop("error", None)
        _save(s)
    return doc


def _valid_doc(doc) -> bool:
    try:
        return (isinstance(doc, dict) and isinstance(doc["counter"], int) and isinstance(doc["groups"], list)
                and isinstance(doc["members"], list) and isinstance(doc["token"], str) and len(doc["token"]) >= 32
                and all(URL.fullmatch(m["url"]) and PIN.fullmatch(m["pin"]) and isinstance(m["id"], str)
                        for m in doc["members"])
                and all(isinstance(g, dict) and isinstance(g.get("name"), str) for g in doc["groups"])
                and _valid_devices(doc.get("devices", {})))
    except (KeyError, TypeError):
        return False


def _valid_devices(d) -> bool:
    from .devices import MAC_RE
    return isinstance(d, dict) and len(d) <= 20000 and all(
        isinstance(k, str) and MAC_RE.match(k) and isinstance(v, str) and 0 < len(v) <= 64
        and not any(ord(c) < 32 for c in v) for k, v in d.items())


def sync_once() -> None:
    with _LOCK:
        s = _load()
        if not s["doc"]:
            return
        me = _me(s)
        mine = next((m for m in s["doc"]["members"] if m["id"] == s["id"]), None)
        if mine and (mine["pin"] != me["pin"] or mine["url"] != me["url"] or mine["name"] != me["name"]) and me["pin"]:
            doc = copy.deepcopy(s["doc"])
            doc["members"] = [me if m["id"] == s["id"] else m for m in doc["members"]]
            _publish(s, doc, "sync")     # tell the others this box's new key or address
            return
        others = [m for m in s["doc"]["members"] if m["id"] != s["id"]]
        token, me_id = s["doc"]["token"], s["id"]
    for m in others:
        try:
            st, r = _call(m["url"], m["pin"], "GET", "/api/sync/doc", None, token, me_id)
            if st == 401 and isinstance(r, dict) and r.get("detail") == "wrong token":
                with _LOCK:
                    ours = _load()["doc"]
                if ours:          # it missed a token change while offline: send it ours with the token it has
                    _push(copy.deepcopy(ours), ours["token"], [m], me_id)
                continue
            if st == 403 and (r or {}).get("detail") == "not a member":
                with _LOCK:
                    s = _load()
                    s["doc"] = None
                    s["error"] = "This box was removed from the sites group by another box."
                    _save(s)
                return
            if st != 200 or not _valid_doc(r):
                raise OSError(f"refused ({st}): {(r or {}).get('detail', '') if isinstance(r, dict) else ''}")
            got = _receive(r, m["id"])
            with _LOCK:
                s = _load()
                _peer(s, m["id"], True, has=r)
                _save(s)
                ours = s["doc"]
            if ours and got is not None and _key(ours) > _key(r):   # they are behind: send ours
                _push(copy.deepcopy(ours), ours["token"], [m], me_id)
        except (OSError, PinMismatch, http.client.HTTPException) as e:
            with _LOCK:
                s = _load()
                _peer(s, m["id"], False, str(e))
                _save(s)


def _behind() -> bool:
    """Is any other member unreachable or not yet on our version?"""
    with _LOCK:
        s = _load()
    doc = s["doc"]
    if not doc:
        return False
    ours = list(_key(doc))
    return any(s["peers"].get(m["id"], {}).get("error") or s["peers"].get(m["id"], {}).get("has") != ours
               for m in doc["members"] if m["id"] != s["id"])


def _loop() -> None:
    wait = min(RETRY, 2.0)                 # catch up soon after the box (or the web UI) starts
    while True:
        _wake.wait(wait)
        _wake.clear()
        try:
            sync_once()
            wait = RETRY if _behind() else EVERY
        except Exception:  # noqa: BLE001 - keep the loop alive
            wait = EVERY


def start() -> None:
    if EVERY > 0:
        threading.Thread(target=_loop, daemon=True, name="sync").start()


# ---- box-to-box API ----
def _box_auth(authorization: str | None, box: str | None) -> dict:
    with _LOCK:
        s = _load()
    doc = s["doc"]
    tok = (authorization or "")[7:] if (authorization or "").startswith("Bearer ") else ""
    if not doc or not tok:
        raise HTTPException(401, "not joined")
    prev = s.get("prev_token") or {}
    good = hmac.compare_digest(tok, doc["token"]) or (
        prev.get("until", 0) > time.time() and hmac.compare_digest(tok, prev.get("token", "")))
    if not good:
        # a box removed while it was away still holds an old token: tell it it was removed, so it stops trying
        if box not in {m["id"] for m in doc["members"]} and any(
                hmac.compare_digest(tok, t) for t in s["old_tokens"]):
            raise HTTPException(403, "not a member")
        raise HTTPException(401, "wrong token")
    if box not in {m["id"] for m in doc["members"]}:
        raise HTTPException(403, "not a member")
    return s


@router.get("/doc")
def get_doc(authorization: str | None = Header(None), x_box_id: str | None = Header(None)):
    return _box_auth(authorization, x_box_id)["doc"]


@router.post("/doc")
def post_doc(doc: dict, authorization: str | None = Header(None), x_box_id: str | None = Header(None)):
    _box_auth(authorization, x_box_id)
    if not _valid_doc(doc):
        raise HTTPException(422, "not a valid document")
    _receive(doc, x_box_id)
    return {"ok": True}


class Accept(BaseModel):
    secret: str = Field(max_length=100)
    member: dict


@router.post("/accept")
def accept(a: Accept):
    """Another box joins with a code made here."""
    m = a.member
    if not (isinstance(m.get("id"), str) and re.fullmatch(r"[0-9a-f]{16}", m["id"]) and isinstance(m.get("url"), str)
            and URL.fullmatch(m["url"]) and isinstance(m.get("pin"), str) and PIN.fullmatch(m["pin"])
            and isinstance(m.get("name"), str) and 0 < len(m["name"]) <= 64):
        raise HTTPException(422, "bad member")
    h = hashlib.sha256(a.secret.encode()).hexdigest()
    with _LOCK:
        s = _load()
        now = time.time()
        s["joins"] = [j for j in s["joins"] if j["until"] > now]
        if not any(hmac.compare_digest(j["hash"], h) for j in s["joins"]):
            _save(s)
            raise HTTPException(403, "This join code is wrong, used or expired. Make a new one.")
        s["joins"] = [j for j in s["joins"] if not hmac.compare_digest(j["hash"], h)]
        if m["id"] == s["id"]:
            raise HTTPException(422, "A box cannot join itself.")
        doc = copy.deepcopy(s["doc"]) if s["doc"] else {
            "v": 1, "counter": 0, "token": secrets.token_urlsafe(32), "members": [_me(s)], "groups": local_groups(),
            "devices": local_devices()}
        doc["members"] = [x for x in doc["members"] if x["id"] != m["id"]] + [
            {"id": m["id"], "name": m["name"][:64], "url": m["url"], "pin": m["pin"]}]
        doc = _publish(s, doc, "join")
    _audit("join", {"what": "box joined", "name": m["name"][:64], "url": m["url"]})
    return doc


# ---- admin API ----
def _status() -> dict:
    with _LOCK:
        s = _load()
    doc = s["doc"]
    me = _me(s)
    out = {"joined": bool(doc), "box": me, "error": s.get("error"), "every": EVERY, "retry": RETRY,
           "codes": len([j for j in s["joins"] if j["until"] > time.time()])}
    if doc:
        names = {m["id"]: m["name"] for m in doc["members"]}
        ours = list(_key(doc))
        out["members"] = [{"id": m["id"], "name": m["name"], "url": m["url"], "me": m["id"] == s["id"],
                           "current": m["id"] == s["id"] or s["peers"].get(m["id"], {}).get("has") == ours,
                           **{k: v for k, v in s["peers"].get(m["id"], {}).items() if k in ("last_ok", "last_try", "error")}}
                          for m in doc["members"]]
        out["version"] = {"counter": doc["counter"], "t": doc.get("t"), "by": doc.get("by"),
                          "box": names.get(doc.get("box"), doc.get("box"))}
        out["groups"] = [g["name"] for g in doc["groups"]]
        out["devices"] = len(doc.get("devices") or {})
    return out


@router.get("")
def get_sync(user: str = Depends(current_user)):
    return _status()


class Url(BaseModel):
    url: str = Field(max_length=300)


@router.put("/url")
def set_url(body: Url, user: str = Depends(current_user)):
    url = body.url.strip().rstrip("/")
    if not URL.fullmatch(url):
        raise HTTPException(422, "Give this box's address as the other boxes reach it, like https://10.1.0.5:8443.")
    with _LOCK:
        s = _load()
        s["url"] = url
        _save(s)
    _wake.set()
    return _status()


@router.post("/code")
def make_code(user: str = Depends(current_user)):
    from .certs import pin
    with _LOCK:
        s = _load()
        if not s["url"]:
            raise HTTPException(422, "First set this box's address.")
        p = pin()
        if not p:
            raise HTTPException(500, "Cannot read this box's certificate.")
        secret = secrets.token_urlsafe(24)
        until = int(time.time()) + CODE_TTL
        s["joins"] = [j for j in s["joins"] if j["until"] > time.time()][-9:] + [
            {"hash": hashlib.sha256(secret.encode()).hexdigest(), "until": until}]
        _save(s)
    raw = json.dumps({"u": s["url"], "p": p, "s": secret, "n": BOX_NAME}, separators=(",", ":")).encode()
    _audit(user, {"what": "join code made"})
    return {"code": CODE_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("="), "until": until}


class Join(BaseModel):
    code: str = Field(max_length=2000)


@router.post("/join")
def join(body: Join, user: str = Depends(current_user)):
    code = "".join(body.code.split())
    try:
        assert code.startswith(CODE_PREFIX)
        b = code[len(CODE_PREFIX):]
        c = json.loads(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)))
        assert URL.fullmatch(c["u"]) and PIN.fullmatch(c["p"]) and isinstance(c["s"], str)
    except (AssertionError, ValueError, KeyError, TypeError):
        raise HTTPException(422, "That is not a join code. Copy the whole code from the other box.")
    with _LOCK:
        s = _load()
        if s["doc"]:
            raise HTTPException(409, "This box is already in a sites group. Leave it first.")
        if not s["url"]:
            raise HTTPException(422, "First set this box's address.")
        me = _me(s)
    mine = local_devices()
    try:
        st, doc = _call(c["u"], c["p"], "POST", "/api/sync/accept", {"secret": c["s"], "member": me}, timeout=30)
    except PinMismatch as e:
        raise HTTPException(502, f"Not joined: {e}")
    except (OSError, http.client.HTTPException) as e:
        raise HTTPException(502, f"Cannot reach {c['u']}: {e}")
    if st != 200 or not _valid_doc(doc):
        raise HTTPException(502, "The other box said no: " + str((doc or {}).get("detail", st) if isinstance(doc, dict) else st))
    if not any(m["url"] == c["u"] and m["pin"] == c["p"] for m in doc["members"]) or me["id"] not in {m["id"] for m in doc["members"]}:
        raise HTTPException(502, "The other box sent an unexpected answer.")
    with _LOCK:
        s = _load()
        s["doc"] = doc
        s.pop("error", None)
        _save(s)
    err = _apply(doc, user)
    _audit(user, {"what": "joined", "with": c.get("n"), "url": c["u"]})
    shared = doc.get("devices") if isinstance(doc.get("devices"), dict) else {}
    extra = {k: v for k, v in mine.items() if k not in shared}
    if extra:                    # this box's own names are added to the group's (the group's win where both named it)
        from . import devices
        with devices._LOCK:
            devices._save_names({**devices.load_saved(), **extra})
        on_device_names_change(user)
    if err:
        with _LOCK:
            s = _load()
            s["error"] = "Joined, but could not use the shared policy here: " + err
            _save(s)
    return _status()


@router.post("/leave")
def leave(user: str = Depends(current_user)):
    with _LOCK:
        s = _load()
        if not s["doc"]:
            raise HTTPException(409, "This box is not in a sites group.")
        doc = copy.deepcopy(s["doc"])
        doc["members"] = [m for m in doc["members"] if m["id"] != s["id"]]
        token = doc["token"]
        if doc["members"]:
            doc["counter"] = s["doc"]["counter"] + 1
            doc.update(t=max(time.time(), s["doc"].get("t", 0) + 0.001), by=user, box=s["id"])
            threading.Thread(target=_push, args=(doc, token, doc["members"], s["id"]), daemon=True).start()
        s["doc"] = None
        s["peers"] = {}
        s["old_tokens"] = []
        s.pop("error", None)
        _save(s)
    _audit(user, {"what": "left"})
    return _status()


@router.delete("/members/{mid}")
def remove(mid: str, user: str = Depends(current_user)):
    with _LOCK:
        s = _load()
        if not s["doc"]:
            raise HTTPException(409, "This box is not in a sites group.")
        if mid == s["id"]:
            raise HTTPException(422, "To take this box out, use Leave.")
        if mid not in {m["id"] for m in s["doc"]["members"]}:
            raise HTTPException(404, "No such box.")
        old = s["doc"]["token"]
        doc = copy.deepcopy(s["doc"])
        gone = next(m["name"] for m in doc["members"] if m["id"] == mid)
        doc["members"] = [m for m in doc["members"] if m["id"] != mid]
        doc["token"] = secrets.token_urlsafe(32)
        s["prev_token"] = {"token": old, "until": time.time() + PREV_TOKEN_DAYS * 86400}
        s["old_tokens"] = [*s["old_tokens"], old][-10:]     # only ever sent out, to members that missed the change
        s["peers"].pop(mid, None)
        # the removed box is not told: it finds out when it next calls (403 "not a member")
        doc_members = doc["members"]
        _publish(s, doc, user, token=old)
        s = _load()
        if len(doc_members) == 1:      # only this box is left: the group is over
            s["doc"] = None
            _save(s)
    _audit(user, {"what": "box removed", "name": gone})
    return _status()


@router.post("/now")
def sync_now(user: str = Depends(current_user)):
    sync_once()
    return _status()


def box_url_hint(request: Request) -> str:
    return "https://" + (request.headers.get("host") or "")
