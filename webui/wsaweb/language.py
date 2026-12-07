"""Settings, Language: the language people on the network see (block page, warning page, access requests) and the
date and time formats of the web interface, the wall screen, the block page and the emails.

CONF (JSON, mode 644: the block page runs as its own user and reads it):
  people    a language from the block page's texts (blockpage/texts.json), or "auto" (each visitor's browser; the default)
  fallback  for "auto" when none of the browser's languages is there
  region    "" (each browser's own formats) or an English-speaking region: the order of day and month, the clock
  clock     "" (as the region), "12" or "24"
The web interface itself stays in English.
"""
import json
import os
import tempfile
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .auth import admin_user, any_user, audit

CONF = os.environ.get("WSA_LANGUAGE", "/etc/wsa/language.json")
DEFAULTS = {"people": "auto", "fallback": "en", "region": "", "clock": ""}
REGIONS = [("", "Each browser's own"), ("en-US", "United States"), ("en-GB", "United Kingdom"), ("en-IE", "Ireland"),
           ("en-CA", "Canada"), ("en-AU", "Australia"), ("en-NZ", "New Zealand"), ("en-ZA", "South Africa"),
           ("en-IN", "India")]
TWELVE = {"en-US", "en-CA", "en-AU", "en-NZ", "en-IN"}
MONTH_FIRST = {"en-US"}

router = APIRouter()


def languages() -> list[dict]:
    from .branding import blockpage
    bp = blockpage()
    return [{"code": k, "name": v.get("language", k)} for k, v in bp.TEXT.items()]


def load() -> dict:
    d = dict(DEFAULTS)
    try:
        with open(CONF) as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            d.update({k: raw[k] for k in DEFAULTS if isinstance(raw.get(k), str)})
    except (OSError, ValueError):
        pass
    return d


def save(d: dict) -> None:
    os.makedirs(os.path.dirname(CONF) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CONF) or ".", prefix=".language-")
    with os.fdopen(fd, "w") as f:
        json.dump({k: d[k] for k in DEFAULTS}, f, indent=1)
    os.chmod(tmp, 0o644)
    os.replace(tmp, CONF)


# ---- for the emails (summary report, alerts) ----
def twelve_hour(d: dict | None = None) -> bool:
    d = d or load()
    return d["clock"] == "12" or (d["clock"] != "24" and d["region"] in TWELVE)


def day(t: float, year: bool = False) -> str:
    """Thu 3 Dec (Thu Dec 3 in the US)."""
    lt = time.localtime(t)
    first = load()["region"] in MONTH_FIRST
    s = time.strftime("%a %b ", lt) + str(lt.tm_mday) if first else time.strftime("%a ", lt) + str(lt.tm_mday) + time.strftime(" %b", lt)
    return s + (time.strftime(" %Y", lt) if year else "")


def clock(t: float) -> str:
    lt = time.localtime(t)
    if twelve_hour():
        return str(int(time.strftime("%I", lt))) + time.strftime(":%M %p", lt)
    return time.strftime("%H:%M", lt)


# ---- API ----
@router.get("/api/format")
def get_format():
    """For every page, before sign-in too (the wall screen has no sign-in): how to show dates and times."""
    d = load()
    return {"region": d["region"], "clock": d["clock"]}


@router.get("/api/settings/language")
def get_language(user: str = Depends(any_user)):
    return {**load(), "languages": languages(), "regions": [{"code": c, "name": n} for c, n in REGIONS]}


class LangIn(BaseModel):
    people: str = "en"
    fallback: str = "en"
    region: str = ""
    clock: str = ""


@router.put("/api/settings/language")
def put_language(body: LangIn, user: str = Depends(admin_user)):
    codes = {x["code"] for x in languages()}
    if body.people not in codes | {"auto"} or body.fallback not in codes:
        raise HTTPException(422, "Pick a language from the list.")
    if body.region not in {c for c, _ in REGIONS} or body.clock not in ("", "12", "24"):
        raise HTTPException(422, "Pick from the lists.")
    before = load()
    new = body.model_dump()
    save(new)
    changed = sorted(k for k in DEFAULTS if before[k] != new[k])
    if changed:
        audit(user, "settings", what="language", changed=changed, **{k: new[k] for k in changed})
    return get_language(user)


@router.get("/api/settings/language/preview")
def preview(lang: str = "en", kind: str = "block", user: str = Depends(any_user)):
    """The block or warning page in a language (with the saved branding), for the tab's preview."""
    from fastapi.responses import Response
    from .branding import SAMPLE, blockpage, has_logo, _logo_version
    bp = blockpage()
    if lang not in bp.TEXT or kind not in SAMPLE:
        raise HTTPException(404, "No such language.")
    site, info = SAMPLE[kind]
    b = bp.brand()
    b["has_logo"] = has_logo()
    th = b.get("theme") or "dark"
    logo_url = f"/api/branding/logo?v={_logo_version()}"
    if kind == "warn":
        html = bp.warn_page(site, "/", "10.0.0.25", info, th, logo_url=logo_url, b=b, lang=lang)
    else:
        html = bp.page(site, "10.0.0.25", info, th, logo_url=logo_url, b=b, form=True, lang=lang)
    return Response(html, media_type="text/html", headers={"X-WSA-Preview": "1"})
