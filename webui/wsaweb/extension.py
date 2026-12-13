"""Settings, Browser extension: an extension for Chrome and Edge, put on the PCs by Group Policy, that tells this box
which pages people open, how (a clicked link, typed in the address bar, a bookmark, back/forward...), their titles,
and how long each page was in front while the person was at the keyboard. The network alone sees site names and
background loads; the browser knows what was actually opened and looked at.

The box builds and signs the extension itself (webui/extension/ + this box's address), with its own key made here
(STATE_DIR/extension.pem, never leaves the box): its id is this box's own. Browsers fetch it from /ext/update.xml and
/ext/filter.crx (Group Policy: ExtensionInstallForcelist; allowed outside the store on domain-joined PCs). The key
the extension sends with its reports comes from Group Policy too (the extension's own policy), not from the file.

Reports go to LOG_DIR/pages.jsonl (rotated with the other logs): one line per page opened ("nav"), time in front
("active") or search ("search": the words, from the big search sites, unless the policy turns that off), with the PC's
address and, when Group Policy gives them, the Windows user and computer names. Those names are what the PC says: shown,
never used to pick a policy group (anyone with the key could claim another name). Searches join the ones seen by HTTPS
inspection (Searches page, wall alerts, device page).

Away from the office: the box also listens on a second port (wsa-away.service, away.py) that answers only the
extension, so a laptop anywhere can report to the box's public name. Each browser first gets its own key (enrol,
with the shared key from Group Policy) and reports with it; one laptop's key can be turned off by itself. A report
from a public address is "away": kept under the laptop's last office address (its public address is not stored),
and only when the administrator lets it (always, in working hours, or never).
"""
import fcntl
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import struct
import subprocess
import tempfile
import threading
import types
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
INSTALLS = os.path.join(STATE_DIR, "ext-installs.json")  # each browser's own key (sha-256), names, office address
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


def _files(box: str, version: str, away: str = "") -> dict[str, bytes]:
    from . import branding
    name = (branding.load().get("name") or "Web filter").strip()[:40]
    out = {}
    for root, _, names in os.walk(SRC):
        for n in names:
            if n.endswith(".md"):  # (the README is for people, not for the browser)
                continue
            full = os.path.join(root, n)
            rel = os.path.relpath(full, SRC).replace(os.sep, "/")
            with open(full, "rb") as f:
                data = f.read()
            if rel in ("manifest.json", "background.js"):
                data = (data.decode().replace('"__AWAY_HOST__"', json.dumps(away + "/*") if away else "")
                        .replace(', ]', ']').replace("__AWAY__", away).replace("__BOX__", box).replace("__VERSION__", version)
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


def _fingerprint(box: str, away: str = "") -> str:
    h = hashlib.sha256((box + " " + away).encode())
    for rel, data in sorted(_files(box, "", away).items()):
        h.update(rel.encode() + b"\0" + data)
    return h.hexdigest()


def build() -> dict:
    """(Re)build when the files or the box's address changed: the version goes up so browsers take the new one."""
    with _LOCK:
        d = _load()
        if not d.get("box"):
            raise HTTPException(409, "Set the box's address first.")
        _ensure_key()
        fp = _fingerprint(d["box"], d.get("away", ""))
        if fp != d.get("fingerprint") or not os.path.exists(CRX):
            d["build"] = int(d.get("build", 0)) + 1
            d["fingerprint"] = fp
            version = f"1.0.{d['build']}"
            data = crx3(_zip(_files(d["box"], version, d.get("away", ""))), _public_der())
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
           "send_searches": d.get("send_searches") is not False, "doh_off": d.get("doh_off", True) is not False,
           "private_off": bool(d.get("private_off")), **away_settings(d), "away_port": AWAY_PORT,
           "by": d.get("by"), "t": d.get("t")}
    if d.get("enabled") and d.get("box"):
        out.update(build())
        out["update_url"] = update_url(d)
        if admin:
            from . import awayblock
            out["token"] = d.get("token", "")
            out["away_filter"] = awayblock.status()
    cur = certs.describe() or {}
    out["cert"] = {"self_signed": bool(cur.get("self_signed", True)), "names": cur.get("names", []), "issuer": cur.get("issuer", "")}
    since = time.time() - 7 * 86400
    seen: dict[str, dict] = {}
    for e in _tail():
        if e.get("t", 0) < since or not e.get("install"):
            continue
        s = seen.setdefault(e["install"], {"install": e["install"], "ip": e.get("ip"), "browser": e.get("browser"),
                                           "version": e.get("version"), "pages": 0, "secs": 0, "searches": 0, "last": 0})
        s["ip"], s["browser"], s["version"] = e.get("ip"), e.get("browser"), e.get("version")
        s["computer"], s["said_user"] = e.get("computer") or s.get("computer"), e.get("user") or s.get("said_user")
        s["last"] = max(s["last"], e.get("t", 0) + e.get("secs", 0))
        if e.get("away"):
            s["away_last"] = max(s.get("away_last", 0), e.get("t", 0) + e.get("secs", 0))
        if e.get("k") == "nav":
            s["pages"] += 1
        elif e.get("k") == "search":
            s["searches"] += 1
        else:
            s["secs"] += e.get("secs", 0)
    keys = installs()
    for i, k in keys.items():  # browsers with a key that did not report this week: listed too (away for long)
        if i not in seen:
            seen[i] = {"install": i, "ip": k.get("ip", ""), "computer": k.get("computer"), "said_user": k.get("user"),
                       "pages": 0, "secs": 0, "searches": 0, "last": k.get("last", 0)}
    ident = Ident()
    for s in seen.values():
        k = keys.get(s["install"], {})
        s["keyed"], s["off"] = bool(k.get("key")), bool(k.get("off"))
        s["away_last"] = max(s.get("away_last", 0), k.get("away_last", 0)) or None
        s["name"] = ident.admin_name(s["ip"]) or ident.auto_name(s["ip"]) if s.get("ip") else None
        s["user"] = ident.user(s["ip"]) if s.get("ip") else None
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
    send_searches: bool = True
    doh_off: bool = True
    private_off: bool = False
    away: str = Field("", max_length=300)        # the address laptops use away from the office ("" = not used)
    away_report: str = Field("always", pattern="^(always|work|off)$")
    work_days: list[int] = Field(default_factory=lambda: [0, 1, 2, 3, 4], max_length=7)
    work_from: str = Field("07:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    work_to: str = Field("18:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    away_block: bool = False   # block in the browser while away (awayblock.py; off: away laptops only report)
    away_scope: str = Field("group", pattern="^(group|security)$")   # what: the group's policy, or security threats only


@router.put("/settings")
def put_settings(body: Setting, user: str = Depends(admin_user)):
    with _LOCK:
        d = _load()
        if body.enabled:
            d["box"] = _origin(body.box or d.get("box", ""))
            d.setdefault("token", secrets.token_urlsafe(24))
        away = _origin(body.away) if body.away.strip() else ""
        if any(not 0 <= x <= 6 for x in body.work_days):
            raise HTTPException(422, "Days are 0 (Monday) to 6 (Sunday).")
        if body.away_report == "work" and (not body.work_days or body.work_from >= body.work_to):
            raise HTTPException(422, "Working hours need at least one day, and a start before the end.")
        was_away = d.get("away", "")
        d.update(enabled=body.enabled, send_query=body.send_query, send_searches=body.send_searches, doh_off=body.doh_off,
                 private_off=body.private_off, away=away, away_report=body.away_report,
                 work_days=sorted(set(body.work_days)), work_from=body.work_from, work_to=body.work_to,
                 away_block=body.away_block, away_scope=body.away_scope, by=user, t=int(time.time()))
        _save(d)
    if bool(away and body.enabled) != bool(was_away and d.get("enabled")) or away != was_away:
        _away_service(bool(away and body.enabled))
    audit(user, "extension-on" if body.enabled else "extension-off", box=d.get("box"), send_query=body.send_query,
          send_searches=body.send_searches, doh_off=body.doh_off, private_off=body.private_off, away=away,
          away_report=body.away_report, away_block=body.away_block, away_scope=body.away_scope)
    from . import awayblock
    awayblock.refresh()  # (in the background: the extension asks for it when it changed)
    return _public(_load(), True)


def _away_service(on: bool) -> None:
    """Start or stop the away listener (wsa-away.service) through the root helper."""
    from .settings import helper
    try:
        helper("away", "on" if on else "off")
    except HTTPException as e:
        raise HTTPException(500, f"Saved, but the away listener could not be {'started' if on else 'stopped'}: {e.detail}")


@router.post("/token")
def new_token(user: str = Depends(admin_user)):
    """A new key for the reports: PCs need the updated policy (download it again)."""
    with _LOCK:
        d = _load()
        d["token"] = secrets.token_urlsafe(24)
        _save(d)
    audit(user, "extension-new-key")
    return _public(_load(), True)


BASE = {"chrome": r"SOFTWARE\Policies\Google\Chrome", "edge": r"SOFTWARE\Policies\Microsoft\Edge"}


def _reg(browser: str, eid: str, update_url: str, token: str, d: dict) -> str:
    base = BASE[browser]
    out = (f"[HKEY_LOCAL_MACHINE\\{base}\\ExtensionInstallForcelist]\r\n"
           f"\"9471\"=\"{eid};{update_url}\"\r\n\r\n"
           f"[HKEY_LOCAL_MACHINE\\{base}\\3rdparty\\extensions\\{eid}\\policy]\r\n"
           f"\"token\"=\"{token}\"\r\n\"send_query\"=dword:{1 if d.get('send_query') else 0:08x}\r\n"
           f"\"send_searches\"=dword:{0 if d.get('send_searches') is False else 1:08x}\r\n\r\n")
    extra = []
    if d.get("doh_off", True):  # the browser's own DNS over HTTPS (and, in Chrome, Encrypted Client Hello) hide sites
        extra.append('"DnsOverHttpsMode"="off"')
        if browser == "chrome":
            extra.append('"EncryptedClientHelloEnabled"=dword:00000000')
    if d.get("private_off"):  # private windows: the extension does not run in them
        extra.append('"IncognitoModeAvailability"=dword:00000001' if browser == "chrome" else '"InPrivateModeAvailability"=dword:00000001')
    if extra:
        out += f"[HKEY_LOCAL_MACHINE\\{base}]\r\n" + "\r\n".join(extra) + "\r\n\r\n"
    return out


def names_note(eid: str) -> str:
    """The user and computer names come from Group Policy preferences, which fill in %LogonUser% and %ComputerName%
    on each PC (a .reg file cannot): said as comments at the end of the file."""
    lines = ["Windows user and computer names (optional): add these as Group Policy *preferences* (Registry items),",
             "which put in each PC's own values. A .reg file cannot do that.",
             "  Computer Configuration > Preferences > Windows Settings > Registry:"]
    for b in BASE.values():
        lines.append(f"    HKEY_LOCAL_MACHINE\\{b}\\3rdparty\\extensions\\{eid}\\policy  computer (REG_SZ) = %ComputerName%")
    lines.append("  User Configuration > Preferences > Windows Settings > Registry:")
    for b in BASE.values():
        lines.append(f"    HKEY_CURRENT_USER\\{b}\\3rdparty\\extensions\\{eid}\\policy  user (REG_SZ) = %LogonUser%")
    return "".join("; " + ln + "\r\n" for ln in lines)


@router.get("/policy.reg")
def policy_reg(browser: str = Query("both", pattern="^(chrome|edge|both)$"), user: str = Depends(admin_user)):
    """The Group Policy settings as a .reg file (import into a GPO's registry preferences, or onto one PC to try)."""
    d = _load()
    if not d.get("enabled"):
        raise HTTPException(409, "Turn the extension on first.")
    b = build()
    url = update_url(d)
    text = "Windows Registry Editor Version 5.00\r\n\r\n" + "".join(
        _reg(x, b["id"], url, d["token"], d) for x in (("chrome", "edge") if browser == "both" else (browser,))) + names_note(b["id"])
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
                         "incognito": bool(e.get("incog")), "said_user": e.get("user"), "computer": e.get("computer"),
                         "away": bool(e.get("away"))})
        elif e.get("k") == "active":
            h = host_of(e.get("url", ""))
            front[h] = front.get(h, 0) + int(e.get("secs", 0))
            total += int(e.get("secs", 0))
    navs.sort(key=lambda n: -n["t"])
    ident = Ident()
    for n in navs[:300]:
        n["name"] = ident.admin_name(n["ip"]) or ident.auto_name(n["ip"])
        n["user"] = n.pop("said_user", None) or ident.user(n["ip"])
    sites = sorted(({"host": h, "secs": s} for h, s in front.items()), key=lambda x: -x["secs"])[:15]
    return {"hours": hours, "pages": navs[:300], "count": len(navs), "by_person": sum(1 for n in navs if n["person"]),
            "front": sites, "front_secs": total}


@router.get("/pages")
def get_pages(hours: int = Query(24, ge=1, le=720), ip: str = Query("", max_length=45), user: str = Depends(current_user)):
    return pages(hours, ip)


# ---- from the browsers ----
CTRL = re.compile(r"[\x00-\x1f\x7f]")
NAME_RE = re.compile(r"[\w][\w .$@\\-]{0,63}")


def said_name(v) -> str | None:
    """A user or computer name the PC sent ('%LogonUser%' when the policy was put in as plain text: not a name)."""
    if not isinstance(v, str):
        return None
    v = v.strip()
    return v if NAME_RE.fullmatch(v) and "%" not in v else None


def new_searches(mark: str) -> tuple[list[dict], str]:
    """Searches added to the log since MARK ("inode:offset", '' for the start), for the reports' history; the new mark.
    A rotated log starts again from its beginning."""
    try:
        ino, pos = (int(x) for x in mark.split(":"))
    except ValueError:
        ino, pos = -1, 0
    try:
        with open(PAGES, "rb") as f:
            st = os.fstat(f.fileno())
            if st.st_ino != ino or st.st_size < pos:
                pos = 0
            f.seek(pos)
            data = f.read(READ_MAX)
    except OSError:
        return [], mark
    end = data.rfind(b"\n") + 1  # whole lines only; the rest next time
    out = []
    for ln in data[:end].split(b"\n"):
        if b'"k":"search"' not in ln:
            continue
        try:
            e = json.loads(ln)
            out.append({"t": int(e["t"]), "client": e.get("ip", ""), "site": host_of(e.get("url", "")), "search": e["search"],
                        "user": e.get("user")})
        except (ValueError, KeyError, TypeError):
            pass
    return out, f"{st.st_ino}:{pos + end}"


_SEARCH_CACHE: dict = {"mark": None, "rows": []}
_SEARCH_LOCK = threading.Lock()
SEARCH_KEEP = 32 * 86400  # the Searches page goes back 31 days


def search_events(since: float, ip: str = "") -> list:
    """Searches the browsers reported, oldest first, shaped like the activity log's events (client, site, search).
    Only the part of the log added since the last call is read (each PC reports every minute)."""
    with _SEARCH_LOCK:
        mark = _SEARCH_CACHE["mark"]
        if mark is None:  # first call: the last READ_MAX of the log
            try:
                st = os.stat(PAGES)
            except OSError:
                return []
            mark = f"{st.st_ino}:{max(0, st.st_size - READ_MAX)}"
        old_ino, old_pos = (int(x) for x in mark.split(":"))
        rows = _SEARCH_CACHE["rows"]
        for _ in range(8):  # catch up, a READ_MAX piece at a time
            got, mark = new_searches(mark)
            ino, pos = (int(x) for x in mark.split(":"))
            if ino != old_ino or pos < old_pos:  # a new log (rotated): start again
                rows = []
            rows += [types.SimpleNamespace(t=b["t"], client=b["client"], site=b["site"], search=b["search"], group=None,
                                           action="browser", via="browser", user=b["user"]) for b in got]
            moved, old_ino, old_pos = pos - old_pos, ino, pos
            if moved < READ_MAX // 2:  # less than a whole piece read: caught up
                break
        cut = time.time() - SEARCH_KEEP
        if rows and rows[0].t < cut:
            rows = [r for r in rows if r.t >= cut]
        rows.sort(key=lambda r: r.t)
        _SEARCH_CACHE.update(mark=mark, rows=rows)
    return [r for r in rows if r.t >= since and (not ip or r.client == ip)]


# ---- each browser's own key, and away from the office ----
AWAY_PORT = int(os.environ.get("WSA_AWAY_PORT", "8444"))
INSTALL_RE = re.compile(r"[A-Za-z0-9-]{8,64}")
_INST_CACHE: dict = {"key": None, "data": {}}


def update_url(d: dict) -> str:
    """Where browsers look for updates: the away address when there is one (it answers inside and outside, so a laptop
    that stays away still gets new versions), else the office address."""
    return (d.get("away") or d["box"]) + "/ext/update.xml"


def away_settings(d: dict) -> dict:
    return {"away": d.get("away", ""), "away_report": d.get("away_report", "always"),
            "work_days": d.get("work_days", [0, 1, 2, 3, 4]), "work_from": d.get("work_from", "07:00"),
            "work_to": d.get("work_to", "18:00"), "away_block": d.get("away_block") is True,
            "away_scope": "security" if d.get("away_scope") == "security" else "group"}


def installs() -> dict:
    """{install id: {key (sha-256 of it), computer, user, ip (last office address), first, last, away_last, off}}"""
    try:
        st = os.stat(INSTALLS)
    except OSError:
        return {}
    k = (st.st_mtime_ns, st.st_size)
    if _INST_CACHE["key"] != k:
        try:
            with open(INSTALLS) as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = {}
        _INST_CACHE.update(key=k, data=data if isinstance(data, dict) else {})
    return _INST_CACHE["data"]


def _change_installs(fn):
    """Read, change and write the file under a lock (the away listener is another process)."""
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(INSTALLS + ".lock", "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        try:
            with open(INSTALLS) as f:
                data = json.load(f)
            if not isinstance(data, dict):
                data = {}
        except (OSError, ValueError):
            data = {}
        out = fn(data)
        fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".ext-installs-")
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.replace(tmp, INSTALLS)
        return out


def _hash(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def is_away(ip: str) -> bool:
    """A public address: the laptop is somewhere else (inside, a private address: the office or its VPN)."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def in_hours(t: float, d: dict) -> bool:
    a = away_settings(d)
    if a["away_report"] == "always":
        return True
    if a["away_report"] == "off":
        return False
    lt = time.localtime(t)
    hm = f"{lt.tm_hour:02d}:{lt.tm_min:02d}"
    return lt.tm_wday in a["work_days"] and a["work_from"] <= hm < a["work_to"]


_RATE: dict = {}


def _rate(what: str, ip: str, per_hour: int) -> None:
    now = time.time()
    k = (what, ip)
    hits = [t for t in _RATE.get(k, []) if t > now - 3600]
    if len(hits) >= per_hour:
        raise HTTPException(429, "Too many, try later.")
    hits.append(now)
    _RATE[k] = hits
    if len(_RATE) > 10000:  # (old addresses go)
        for x in [x for x, v in _RATE.items() if not v or v[-1] < now - 3600]:
            del _RATE[x]


def _who(request: Request, d: dict, listener_away: bool) -> tuple[str | None, bool]:
    """Who is reporting: (install id when it used its own key, away). The shared key from Group Policy is
    accepted from inside only (an office or VPN address); away, only a browser's own key."""
    ip = request.client.host if request.client else ""
    away = is_away(ip)
    if not d.get("enabled"):
        raise HTTPException(403, "Not accepted.")
    inst, key = request.headers.get("x-wsa-install", ""), request.headers.get("x-wsa-key", "")
    if inst and key:
        k = installs().get(inst)
        if not k or not k.get("key") or not secrets.compare_digest(_hash(key), k["key"]):
            raise HTTPException(401, "Unknown key.")  # (the browser asks for a new one)
        if k.get("off"):
            raise HTTPException(403, "Turned off.")
        return inst, away
    tok = request.headers.get("x-wsa-ext", "")
    if not d.get("token") or not secrets.compare_digest(tok, d["token"]):
        raise HTTPException(403, "Not accepted.")
    if away:
        raise HTTPException(403, "Away from the office, only a browser's own key is accepted.")
    return None, False


class Enrol(BaseModel):
    install: str = Field(max_length=64)
    computer: str = Field("", max_length=200)
    user: str = Field("", max_length=200)


def enrol(request: Request, body: Enrol) -> dict:
    """A browser's own key, given for the shared key from Group Policy (also away: laptops can be gone for years)."""
    d = _load()
    ip = request.client.host if request.client else ""
    tok = request.headers.get("x-wsa-ext", "")
    if not d.get("enabled") or not d.get("token") or not secrets.compare_digest(tok, d["token"]):
        raise HTTPException(403, "Not accepted.")
    if not INSTALL_RE.fullmatch(body.install):
        raise HTTPException(422, "Not understood.")
    _rate("enrol", ip, 30)
    _rate("enrol", "*", 2000)
    key = secrets.token_urlsafe(24)
    now = int(time.time())

    def change(data):
        k = data.get(body.install) or {"first": now}
        if k.get("off"):
            raise HTTPException(403, "Turned off.")
        if len(data) >= 20000 and body.install not in data:
            raise HTTPException(507, "Too many browsers.")
        k.update(key=_hash(key), last=now, enrolled=now)
        for f in ("computer", "user"):
            if v := said_name(getattr(body, f)):
                k[f] = v
        if not is_away(ip):
            k["ip"] = ip
        data[body.install] = k
    _change_installs(change)
    return {"key": key, **_config(d)}


def _config(d: dict) -> dict:
    a = away_settings(d)
    return {"away_report": a["away_report"], "work_days": a["work_days"], "work_from": a["work_from"],
            "work_to": a["work_to"], "away_block": a["away_block"]}


def config(request: Request) -> dict:
    """What the extension needs to know: when it may report while away."""
    d = _load()
    _who(request, d, False)
    return _config(d)


@router.post("/enrol")
def enrol_here(request: Request, body: Enrol):
    return enrol(request, body)


@router.get("/config")
def config_here(request: Request):
    return config(request)


class InstallOff(BaseModel):
    off: bool


@router.put("/installs/{install}")
def install_off(install: str, body: InstallOff, user: str = Depends(admin_user)):
    """Turn one browser's key off (a lost or given-away laptop), or back on (it then asks for a new key)."""
    def change(data):
        if install not in data:
            raise HTTPException(404, "No such browser.")
        data[install]["off"] = body.off
        if body.off:
            data[install].pop("key", None)
        return data[install]
    k = _change_installs(change)
    audit(user, "extension-browser-off" if body.off else "extension-browser-on", install=install,
          computer=k.get("computer"))
    return {"ok": True}


@router.post("/events")
async def events_here(request: Request):
    return await events(request, False)


async def events(request: Request, listener_away: bool):
    d = _load()
    inst, away = _who(request, d, listener_away)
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
    install = inst or str(body.get("install", ""))[:64]
    known = installs().get(install, {})
    if away:  # kept under the laptop's last office address; where it is now is not stored
        ip = known.get("ip", "")
    meta = {"ip": ip, "install": install, "browser": str(body.get("browser", ""))[:20],
            "version": str(body.get("version", ""))[:20], **({"away": True} if away else {})}
    for k in ("user", "computer"):
        if v := said_name(body.get(k)):
            meta[k] = v
    now = time.time()
    if inst:  # remember where it was last seen (written when that changes, or every few minutes)
        stamp = "away_last" if away else "last"
        if (not away and known.get("ip") != ip) or now - known.get(stamp, 0) > 300 or \
                any(meta.get(f) and meta[f] != known.get(f) for f in ("computer", "user")):
            def change(data):
                k = data.get(inst)
                if k is not None:
                    k[stamp] = int(now)
                    if not away:
                        k["ip"] = ip
                    k.update({f: meta[f] for f in ("computer", "user") if meta.get(f)})
            _change_installs(change)
    if away and not in_hours(now, d):
        if away_settings(d)["away_report"] == "off":
            return {"ok": True, "kept": 0}
    lines = []
    for e in evs[:1000]:
        if not isinstance(e, dict) or e.get("k") not in ("nav", "active", "search"):
            continue
        try:
            t = int(e["t"])
        except (KeyError, TypeError, ValueError):
            continue
        if not now - 14 * 86400 < t < now + 300:  # a PC's clock far off, or very old
            continue
        if away and not in_hours(t, d):  # outside working hours, away: not kept
            continue
        url = str(e.get("url", ""))[:600]
        if not url.startswith(("http://", "https://")):
            continue
        r = {"t": t, "k": e["k"], "url": url, "title": str(e.get("title", ""))[:300], **meta}
        if e["k"] == "nav":
            r["how"] = str(e.get("how", ""))[:30]
            r["q"] = [str(x)[:30] for x in (e.get("q") or [])[:6]] if isinstance(e.get("q"), list) else []
            r["incog"] = bool(e.get("incog"))
        elif e["k"] == "search":
            words = " ".join(CTRL.sub(" ", str(e.get("search", ""))).split())[:200]
            if not words:
                continue
            r["search"] = words
        else:
            try:
                r["secs"] = max(0, min(3600, int(e.get("secs", 0))))
            except (TypeError, ValueError):
                continue
            if not away:   # for screenshots by what is on screen (onscreen.py)
                from .onscreen import note_page
                note_page(meta.get("user", ""), ip, t, r["secs"], host_of(url), r["title"])
        lines.append(json.dumps(r, separators=(",", ":")) + "\n")
    if lines:
        os.makedirs(os.path.dirname(PAGES), exist_ok=True)
        with _LOCK, open(PAGES, "a") as f:
            f.write("".join(lines))
    return {"ok": True, "kept": len(lines)}


# ---- what browsers download (no sign-in: Group Policy points them here) ----
@public.get("/update.xml")
def update_xml(away: bool = False):
    d = _load()
    if not d.get("enabled"):
        raise HTTPException(404, "Not here.")
    b = build()
    base = d["away"] if away and d.get("away") else d["box"]
    xml = ("<?xml version='1.0' encoding='UTF-8'?>\n<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n"
           f"  <app appid='{b['id']}'>\n    <updatecheck codebase='{base}/ext/filter.crx' version='{b['version']}' />\n"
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

