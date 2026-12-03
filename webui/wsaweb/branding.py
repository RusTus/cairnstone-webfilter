"""Branding: the organisation's name and logo (web interface, sign-in page, block and warning pages) and the texts
people see: the block and warning pages (with placeholders) and the emails the box sends (sender name, subject tag,
footer).

Settings: CONF (JSON). The logo: LOGO (PNG, JPEG, GIF or WebP; never SVG, which can carry scripts). The block page
(blockpage/blockpage.py) reads both files itself; this module also uses its renderer for the preview, so the
preview is exactly what people will see.
"""
import base64
import binascii
import importlib.util
import json
import os
import re
import socket
import tempfile
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from .auth import audit, current_user

CONF = os.environ.get("WSA_BRANDING", "/etc/wsa/branding.json")
LOGO = os.environ.get("WSA_BRANDING_LOGO", "/etc/wsa/branding-logo")
MAX_LOGO = 256 * 1024
_here = os.path.dirname(os.path.abspath(__file__))
BLOCKPAGE = os.environ.get("WSA_BLOCKPAGE_PY") or next(
    (p for p in ("/usr/local/lib/wsa/blockpage.py", os.path.join(_here, "..", "..", "blockpage", "blockpage.py"))
     if os.path.exists(p)), "/usr/local/lib/wsa/blockpage.py")
EMAIL_DEFAULTS = {"email_from_name": "", "email_tag": "Web filter", "email_footer": "Sent by the web filter on {box}."}
LIMITS = {"name": 80, "contact": 160, "theme": 8, "block_title": 120, "block_text": 1500, "warn_title": 120,
          "warn_text": 1500, "email_from_name": 80, "email_tag": 40, "email_footer": 600}

router = APIRouter(prefix="/api/branding")
_bp = None


def blockpage():
    """The block page's own module (its defaults and renderer)."""
    global _bp
    if _bp is None:
        spec = importlib.util.spec_from_file_location("wsa_blockpage", BLOCKPAGE)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.BRANDING, mod.LOGO = CONF, LOGO
        _bp = mod
    return _bp


def defaults() -> dict:
    return {**blockpage().DEFAULTS, **EMAIL_DEFAULTS}


def _raw() -> dict:
    try:
        with open(CONF) as f:
            d = json.load(f)
        return {k: v for k, v in d.items() if k in LIMITS and isinstance(v, str)} if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def load() -> dict:
    """The settings with defaults for anything left empty."""
    d = defaults()
    d.update({k: v for k, v in _raw().items() if v.strip()})
    return d


def has_logo() -> bool:
    try:
        with open(LOGO, "rb") as f:
            return blockpage().logo_type(f.read(16)) is not None
    except OSError:
        return False


def _logo_version() -> int:
    try:
        return int(os.stat(LOGO).st_mtime)
    except OSError:
        return 0


def _write(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".branding-")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(tmp, 0o644)  # the block page runs as its own user and reads it
    os.replace(tmp, path)


# ---- emails (used by alerts and the summary report) ----
def email_tag() -> str:
    return load()["email_tag"]


def email_subject(rest: str) -> str:
    return f"[{email_tag()} {socket.gethostname()}] {rest}"


def email_from_name() -> str:
    return load()["email_from_name"]


def email_footer() -> str:
    d = load()
    return re.sub(r"\{(\w+)\}", lambda m: {"box": socket.gethostname(), "organisation": d["name"] or "this organisation",
                                           "contact": d["contact"] or "your administrator"}.get(m.group(1), m.group(0)),
                  d["email_footer"])


# ---- API ----
@router.get("/public")
def public():
    """For the sign-in page and the top bar (no sign-in needed): the name and whether there is a logo."""
    d = load()
    return {"name": d["name"], "logo": has_logo(), "v": _logo_version()}


@router.get("/logo")
def get_logo():
    try:
        with open(LOGO, "rb") as f:
            data = f.read(MAX_LOGO + 1)
    except OSError:
        raise HTTPException(404, "No logo.")
    mime = blockpage().logo_type(data)
    if not mime:
        raise HTTPException(404, "No logo.")
    return Response(data, media_type=mime, headers={"Cache-Control": "max-age=300"})


@router.get("")
def get_branding(user: str = Depends(current_user)):
    return {"settings": {k: _raw().get(k, "") for k in LIMITS}, "defaults": defaults(), "logo": has_logo(),
            "v": _logo_version(), "placeholders": list(blockpage().PLACEHOLDERS), "box": socket.gethostname()}


class Settings(BaseModel):
    name: str = ""
    contact: str = ""
    theme: str = ""
    block_title: str = ""
    block_text: str = ""
    warn_title: str = ""
    warn_text: str = ""
    email_from_name: str = ""
    email_tag: str = ""
    email_footer: str = ""


def _clean(body: Settings) -> dict:
    d = body.model_dump()
    for k, n in LIMITS.items():
        v = d[k].replace("\r\n", "\n").strip()
        if len(v) > n:
            raise HTTPException(422, f"Too long: at most {n} characters.")
        if k not in ("block_text", "warn_text", "email_footer"):
            v = " ".join(v.split())
        if any(ord(c) < 32 and c != "\n" for c in v):
            raise HTTPException(422, "Remove the control characters.")
        d[k] = v
    if d["theme"] not in ("", "dark", "light", "auto"):
        raise HTTPException(422, "Theme: dark, light or auto.")
    if re.search(r"[\[\]]", d["email_tag"]):
        raise HTTPException(422, "The subject tag cannot contain [ or ].")
    return d


@router.put("")
def put_branding(body: Settings, user: str = Depends(current_user)):
    d = _clean(body)
    before = _raw()
    _write(CONF, json.dumps(d, indent=1).encode())
    changed = sorted(k for k in LIMITS if before.get(k, "") != d[k])
    audit(user, "branding", what="settings", changed=changed)
    return get_branding(user)


class Logo(BaseModel):
    data: str = Field(max_length=MAX_LOGO * 2)  # base64 (bigger is refused with a clear message below)


@router.put("/logo")
def put_logo(body: Logo, user: str = Depends(current_user)):
    try:
        data = base64.b64decode(body.data, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(422, "Not a picture.")
    if len(data) > MAX_LOGO:
        raise HTTPException(413, f"The logo can be at most {MAX_LOGO // 1024} KB. Make it smaller (about 400 pixels wide is plenty).")
    if not blockpage().logo_type(data):
        raise HTTPException(415, "Use a PNG, JPEG, GIF or WebP picture (SVG is not accepted).")
    _write(LOGO, data)
    audit(user, "branding", what="logo", bytes=len(data))
    return get_branding(user)


@router.delete("/logo")
def delete_logo(user: str = Depends(current_user)):
    try:
        os.unlink(LOGO)
    except FileNotFoundError:
        pass
    audit(user, "branding", what="logo removed")
    return get_branding(user)


SAMPLE = {"block": ("games.example", {"blocked": True, "category": "games", "group": "Students"}),
          "warn": ("social.example", {"blocked": True, "warn": True, "category": "social_networks", "group": "Staff",
                                      "minutes": 60})}


@router.get("/preview")
def preview(request: Request, kind: str = "block", theme: str = "", d: str = "", user: str = Depends(current_user)):
    """The block or warning page as it would look with the draft settings `d` (base64url JSON) - unsaved edits."""
    if kind not in SAMPLE:
        raise HTTPException(404, "block or warn")
    draft = {}
    if d:
        try:
            got = json.loads(base64.urlsafe_b64decode(d + "=" * (-len(d) % 4)))
            draft = {k: str(v)[:LIMITS[k]] for k, v in got.items() if k in LIMITS and isinstance(v, str)}
        except (ValueError, binascii.Error):
            raise HTTPException(422, "Bad draft.")
    bp = blockpage()
    b = {k: v for k, v in load().items() if k in bp.DEFAULTS}  # saved settings, then the unsaved edits
    if d:
        b = dict(bp.DEFAULTS)
        b.update({k: v for k, v in draft.items() if k in bp.DEFAULTS and v.strip()})
    b["has_logo"] = has_logo()
    th = theme if theme in ("dark", "light") else b["theme"] or "dark"
    logo_url = f"/api/branding/logo?v={_logo_version()}"
    site, info = SAMPLE[kind]
    if kind == "warn":
        html = bp.warn_page(site, "/", "10.0.0.25", info, th, logo_url=logo_url, b=b)
    else:
        html = bp.page(site, "10.0.0.25", info, th, logo_url=logo_url, b=b)
    return Response(html, media_type="text/html", headers={"X-WSA-Preview": "1"})


@router.get("/email-preview")
def email_preview(user: str = Depends(current_user)):
    """A sample alert email with the saved settings."""
    from . import alerts
    mail = alerts.load()["email"]
    sender = mail["sender"] or "filter@example.org"
    name = email_from_name()
    return {"from": f"{name} <{sender}>" if name else sender,
            "subject": email_subject("1 serious alert: Malware"),
            "text": "Serious: Malware blocked for 10.0.0.25 (laptop-12): bad.example\n\nOpen the wall screen or the "
                    f"Dashboard for details.\n\n-- \n{email_footer()}\n",
            "t": int(time.time())}
