"""Settings, Browser extension: an extension for Chrome and Edge, put on the PCs by Group Policy, that tells this box
which pages people open, how (a clicked link, typed in the address bar, a bookmark, back/forward...), their titles,
and how long each page was in front while the person was at the keyboard. The network alone sees site names and
background loads; the browser knows what was actually opened and looked at.

The box builds and signs the extension itself (webui/extension/ + this box's address), with its own key made here
(STATE_DIR/extension.pem, never leaves the box): its id is this box's own. Browsers fetch it from /ext/update.xml and
/ext/filter.crx (Group Policy: ExtensionInstallForcelist; allowed outside the store on domain-joined PCs). The key
the extension sends with its reports comes from Group Policy too (the extension's own policy), not from the file.

Reports go to LOG_DIR/pages.jsonl (rotated with the other logs): one line per page opened ("nav") or time in front
("active"), with the PC's address, so the Devices and people pages can show them.
"""
import hashlib
import io
import json
import os
import re
import secrets
import struct
import subprocess
import tempfile
import threading
import time
import zipfile

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit, current_user

router = APIRouter(prefix="/api/ext")
public = APIRouter(prefix="/ext")
SRC = os.environ.get("WSA_EXT_SRC", os.path.join(os.path.dirname(__file__), "..", "extension"))
KEY = os.path.join(STATE_DIR, "extension.pem")
CONF = os.path.join(STATE_DIR, "extension.json")
CRX = os.path.join(STATE_DIR, "extension.crx")
PAGES = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "pages.jsonl")
MAX_BODY = 1 << 20
READ_MAX = 32 << 20          # the newest part of the log read for the views
_LOCK = threading.Lock()
# how a page was opened (Chrome's transition types), in words
HOW = {"link": "Clicked a link", "typed": "Typed the address", "auto_bookmark": "Bookmark", "generated": "Searched from the address bar",
       "keyword": "Searched from the address bar", "keyword_generated": "Searched from the address bar", "form_submit": "Sent a form",
       "reload": "Reload", "auto_toplevel": "Opened by another program", "start_page": "Start page", "manual_subframe": "Frame"}
BY_PERSON = {"link", "typed", "auto_bookmark", "generated", "keyword", "keyword_generated", "form_submit"}


# ---- settings ----
BOX_RE = re.compile(r"https://[A-Za-z0-9.-]+(:\d{1,5})?")


def _load() -> dict:
    try:
        with open(CONF) as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(d, dict):
        return {}
    # (a file from elsewhere, e.g. a restored backup: the address goes into public pages, so check it again)
    if not isinstance(d.get("box", ""), str) or (d.get("box") and not BOX_RE.fullmatch(d["box"])):
        d["box"] = ""
    return d


def _save(d: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".extension-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, CONF)


def _origin(box: str) -> str:
    box = box.strip().rstrip("/")
    if not BOX_RE.fullmatch(box):
        raise HTTPException(422, "Give the address as https://name or https://name:port (the name PCs use for this box).")
    return box


# ---- the key and the extension's id ----
def _ensure_key() -> None:
    if os.path.exists(KEY):
        return
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = KEY + ".new"
    old = os.umask(0o077)
    try:
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", tmp],
                       check=True, capture_output=True, timeout=60)
    finally:
        os.umask(old)
    os.replace(tmp, KEY)


def _public_der() -> bytes:
    return subprocess.run(["openssl", "pkey", "-in", KEY, "-pubout", "-outform", "DER"], check=True,
                          capture_output=True, timeout=20).stdout


def ext_id(der: bytes) -> str:
    """Chrome's id: the first 16 bytes of the public key's SHA-256, as letters a-p."""
    return "".join("abcdefghijklmnop"[int(c, 16)] for c in hashlib.sha256(der).hexdigest()[:32])


def _sign(data: bytes) -> bytes:
    return subprocess.run(["openssl", "dgst", "-sha256", "-sign", KEY], input=data, check=True, capture_output=True,
                          timeout=30).stdout


# ---- building: the files with this box's address, zipped, signed (CRX version 3) ----
def _varint(n: int) -> bytes:
    out = b""
    while True:
        b, n = n & 0x7F, n >> 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def _field(num: int, data: bytes) -> bytes:
    return _varint(num << 3 | 2) + _varint(len(data)) + data


def _files(box: str, version: str) -> dict[str, bytes]:
    from . import branding
    name = (branding.load().get("name") or "Web filter").strip()[:40]
    out = {}
    for root, _, names in os.walk(SRC):
        for n in names:
            full = os.path.join(root, n)
            rel = os.path.relpath(full, SRC).replace(os.sep, "/")
            with open(full, "rb") as f:
                data = f.read()
            if rel in ("manifest.json", "background.js"):
                data = (data.decode().replace("__BOX__", box).replace("__VERSION__", version)
                        .replace("__NAME__", json.dumps(name)[1:-1])).encode()
            out[rel] = data
    return out


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in sorted(files):
            zi = zipfile.ZipInfo(rel, (2024, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, files[rel])
    return buf.getvalue()


def crx3(zipped: bytes, der: bytes) -> bytes:
    crx_id = hashlib.sha256(der).digest()[:16]
    signed_data = _field(1, crx_id)
    sig = _sign(b"CRX3 SignedData\x00" + struct.pack("<I", len(signed_data)) + signed_data + zipped)
    header = _field(2, _field(1, der) + _field(2, sig)) + _field(10000, signed_data)
    return b"Cr24" + struct.pack("<II", 3, len(header)) + header + zipped


def _fingerprint(box: str) -> str:
    h = hashlib.sha256(box.encode())
    for rel, data in sorted(_files(box, "").items()):
        h.update(rel.encode() + b"\0" + data)
    return h.hexdigest()


def build() -> dict:
    """(Re)build when the files or the box's address changed: the version goes up so browsers take the new one."""
    with _LOCK:
        d = _load()
        if not d.get("box"):
            raise HTTPException(409, "Set the box's address first.")
        _ensure_key()
        fp = _fingerprint(d["box"])
        if fp != d.get("fingerprint") or not os.path.exists(CRX):
            d["build"] = int(d.get("build", 0)) + 1
            d["fingerprint"] = fp
            version = f"1.0.{d['build']}"
            data = crx3(_zip(_files(d["box"], version)), _public_der())
            tmp = CRX + ".new"
            with open(tmp, "wb") as f:
                f.write(data)
            os.replace(tmp, CRX)
            _save(d)
        return {"id": ext_id(_public_der()), "version": f"1.0.{d['build']}"}


# ---- the views ----
def _tail() -> list[dict]:
    try:
        with open(PAGES, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - READ_MAX))
            data = f.read()
    except OSError:
        return []
    lines = data.split(b"\n")
    if size > READ_MAX:
        lines = lines[1:]
    out = []
    for ln in lines:
        try:
            out.append(json.loads(ln))
        except ValueError:
            pass
    return out


def host_of(url: str) -> str:
    m = re.match(r"https?://([^/:]+)", url or "")
    return (m[1] if m else "").lower()


def _public(d: dict, admin: bool) -> dict:
    from . import certs
    from .devices import Ident
    out = {"enabled": bool(d.get("enabled")), "box": d.get("box", ""), "send_query": bool(d.get("send_query")),
           "by": d.get("by"), "t": d.get("t")}
    if d.get("enabled") and d.get("box"):
        out.update(build())
        out["update_url"] = d["box"] + "/ext/update.xml"
        if admin:
            out["token"] = d.get("token", "")
    cur = certs.describe() or {}
    out["cert"] = {"self_signed": bool(cur.get("self_signed", True)), "names": cur.get("names", []), "issuer": cur.get("issuer", "")}
    since = time.time() - 7 * 86400
    seen: dict[str, dict] = {}
    for e in _tail():
        if e.get("t", 0) < since or not e.get("install"):
            continue
        s = seen.setdefault(e["install"], {"install": e["install"], "ip": e.get("ip"), "browser": e.get("browser"),
                                           "version": e.get("version"), "pages": 0, "secs": 0, "last": 0})
        s["ip"], s["browser"], s["version"] = e.get("ip"), e.get("browser"), e.get("version")
        s["last"] = max(s["last"], e.get("t", 0) + e.get("secs", 0))
        if e.get("k") == "nav":
            s["pages"] += 1
        else:
            s["secs"] += e.get("secs", 0)
    ident = Ident()
    for s in seen.values():
        s["name"] = ident.admin_name(s["ip"]) or ident.auto_name(s["ip"])
        s["user"] = ident.user(s["ip"])
    out["devices"] = sorted(seen.values(), key=lambda s: -s["last"])[:500]
    return out


@router.get("")
def get_ext(request: Request, user: str = Depends(admin_user)):
    d = _load()
    r = _public(d, True)
    r["suggested_box"] = f"https://{request.headers.get('host', '')}" if request.headers.get("host") else ""
    return r


class Setting(BaseModel):
    enabled: bool
    box: str = Field("", max_length=300)
    send_query: bool = False


@router.put("/settings")
def put_settings(body: Setting, user: str = Depends(admin_user)):
    with _LOCK:
        d = _load()
        if body.enabled:
            d["box"] = _origin(body.box or d.get("box", ""))
            d.setdefault("token", secrets.token_urlsafe(24))
        d.update(enabled=body.enabled, send_query=body.send_query, by=user, t=int(time.time()))
        _save(d)
    audit(user, "extension-on" if body.enabled else "extension-off", box=d.get("box"), send_query=body.send_query)
    return _public(_load(), True)


@router.post("/token")
def new_token(user: str = Depends(admin_user)):
    """A new key for the reports: PCs need the updated policy (download it again)."""
    with _LOCK:
        d = _load()
        d["token"] = secrets.token_urlsafe(24)
        _save(d)
    audit(user, "extension-new-key")
    return _public(_load(), True)


def _reg(browser: str, eid: str, update_url: str, token: str, send_query: bool) -> str:
    base = {"chrome": r"SOFTWARE\Policies\Google\Chrome", "edge": r"SOFTWARE\Policies\Microsoft\Edge"}[browser]
    return (f"[HKEY_LOCAL_MACHINE\\{base}\\ExtensionInstallForcelist]\r\n"
            f"\"9471\"=\"{eid};{update_url}\"\r\n\r\n"
            f"[HKEY_LOCAL_MACHINE\\{base}\\3rdparty\\extensions\\{eid}\\policy]\r\n"
            f"\"token\"=\"{token}\"\r\n\"send_query\"=dword:{1 if send_query else 0:08x}\r\n\r\n")


@router.get("/policy.reg")
def policy_reg(browser: str = Query("both", pattern="^(chrome|edge|both)$"), user: str = Depends(admin_user)):
    """The Group Policy settings as a .reg file (import into a GPO's registry preferences, or onto one PC to try)."""
    d = _load()
    if not d.get("enabled"):
        raise HTTPException(409, "Turn the extension on first.")
    b = build()
    url = d["box"] + "/ext/update.xml"
    text = "Windows Registry Editor Version 5.00\r\n\r\n" + "".join(
        _reg(x, b["id"], url, d["token"], bool(d.get("send_query"))) for x in (("chrome", "edge") if browser == "both" else (browser,)))
    audit(user, "extension-policy-download", browser=browser)
    return Response(text.encode("utf-16"), media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="browser-extension-{browser}.reg"'})


def _how(e: dict) -> str:
    q = e.get("q") or []
    if "forward_back" in q:
        return "Back or forward"
    if "client_redirect" in q or "server_redirect" in q:
        return "Redirect"
    return HOW.get(e.get("how", ""), e.get("how", ""))


def pages(hours: int, ip: str = "", now: float | None = None) -> dict:
    """Pages opened (newest first) and time in front per site, for one PC or all."""
    from .devices import Ident
    since = (now or time.time()) - hours * 3600
    navs, front = [], {}
    total = 0
    for e in _tail():
        if e.get("t", 0) < since or (ip and e.get("ip") != ip):
            continue
        if e.get("k") == "nav":
            q = e.get("q") or []
            person = e.get("how") in BY_PERSON and "client_redirect" not in q and "server_redirect" not in q
            navs.append({"t": e["t"], "ip": e.get("ip"), "url": e.get("url"), "host": host_of(e.get("url", "")),
                         "title": e.get("title", ""), "how": _how(e), "person": person or "forward_back" in q,
                         "incognito": bool(e.get("incog"))})
        elif e.get("k") == "active":
            h = host_of(e.get("url", ""))
            front[h] = front.get(h, 0) + int(e.get("secs", 0))
            total += int(e.get("secs", 0))
    navs.sort(key=lambda n: -n["t"])
    ident = Ident()
    for n in navs[:300]:
        n["name"] = ident.admin_name(n["ip"]) or ident.auto_name(n["ip"])
        n["user"] = ident.user(n["ip"])
    sites = sorted(({"host": h, "secs": s} for h, s in front.items()), key=lambda x: -x["secs"])[:15]
    return {"hours": hours, "pages": navs[:300], "count": len(navs), "by_person": sum(1 for n in navs if n["person"]),
            "front": sites, "front_secs": total}


@router.get("/pages")
def get_pages(hours: int = Query(24, ge=1, le=720), ip: str = Query("", max_length=45), user: str = Depends(current_user)):
    return pages(hours, ip)


# ---- from the browsers ----
@router.post("/events")
async def events(request: Request):
    d = _load()
    tok = request.headers.get("x-wsa-ext", "")
    if not d.get("enabled") or not d.get("token") or not secrets.compare_digest(tok, d["token"]):
        raise HTTPException(403, "Not accepted.")
    raw = await request.body()
    if len(raw) > MAX_BODY:
        raise HTTPException(413, "Too large.")
    try:
        body = json.loads(raw)
        evs = body["events"]
        assert isinstance(evs, list)
    except (ValueError, KeyError, TypeError, AssertionError):
        raise HTTPException(422, "Not understood.")
    ip = request.client.host if request.client else "?"
    meta = {"ip": ip, "install": str(body.get("install", ""))[:40], "browser": str(body.get("browser", ""))[:20],
            "version": str(body.get("version", ""))[:20]}
    now = time.time()
    lines = []
    for e in evs[:1000]:
        if not isinstance(e, dict) or e.get("k") not in ("nav", "active"):
            continue
        try:
            t = int(e["t"])
        except (KeyError, TypeError, ValueError):
            continue
        if not now - 14 * 86400 < t < now + 300:  # a PC's clock far off, or very old
            continue
        url = str(e.get("url", ""))[:600]
        if not url.startswith(("http://", "https://")):
            continue
        r = {"t": t, "k": e["k"], "url": url, "title": str(e.get("title", ""))[:300], **meta}
        if e["k"] == "nav":
            r["how"] = str(e.get("how", ""))[:30]
            r["q"] = [str(x)[:30] for x in (e.get("q") or [])[:6]] if isinstance(e.get("q"), list) else []
            r["incog"] = bool(e.get("incog"))
        else:
            try:
                r["secs"] = max(0, min(3600, int(e.get("secs", 0))))
            except (TypeError, ValueError):
                continue
        lines.append(json.dumps(r, separators=(",", ":")) + "\n")
    if lines:
        os.makedirs(os.path.dirname(PAGES), exist_ok=True)
        with _LOCK, open(PAGES, "a") as f:
            f.write("".join(lines))
    return {"ok": True, "kept": len(lines)}


# ---- what browsers download (no sign-in: Group Policy points them here) ----
@public.get("/update.xml")
def update_xml():
    d = _load()
    if not d.get("enabled"):
        raise HTTPException(404, "Not here.")
    b = build()
    xml = ("<?xml version='1.0' encoding='UTF-8'?>\n<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n"
           f"  <app appid='{b['id']}'>\n    <updatecheck codebase='{d['box']}/ext/filter.crx' version='{b['version']}' />\n"
           "  </app>\n</gupdate>\n")
    return Response(xml, media_type="application/xml", headers={"Cache-Control": "no-cache"})


@public.get("/filter.crx")
def crx_file():
    d = _load()
    if not d.get("enabled"):
        raise HTTPException(404, "Not here.")
    build()
    with open(CRX, "rb") as f:
        data = f.read()
    return Response(data, media_type="application/x-chrome-extension", headers={"Cache-Control": "no-cache"})

