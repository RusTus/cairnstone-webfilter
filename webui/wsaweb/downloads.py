"""Download type rules and trusted download sites (dnsfilter/downloads.json, dnsfilter/src/downloads.rs).

A group blocks a kind of download with "dl:<kind>" in its block_categories. The filter recognises downloads where
it sees them: plain HTTP through the proxy, and HTTPS in inspected groups. Trusted download sites (the vendors'
own download servers) are never checked. The admin can add and take off sites (LOCAL: {"add": [...], "remove":
[...]}); sites where anyone can upload files ("never" in the built-in file) need a second confirmation.
"""
import json
import os
import subprocess
import tempfile

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import admin_user, audit, current_user

_REPO = os.path.join(os.path.dirname(__file__), "..", "..", "dnsfilter", "downloads.json")
FILE = os.environ.get("WSA_DOWNLOADS_FILE") or ("/usr/local/lib/wsa/downloads.json"
                                               if os.path.exists("/usr/local/lib/wsa/downloads.json") else _REPO)
LOCAL = os.environ.get("WSA_DOWNLOADS_LOCAL", "/etc/wsa/downloads.json")

KINDS = {
    "dl:programs": {"name": "Programs", "help": "Windows programs and installers (.exe, .msi), apps (.apk, .dmg, .pkg)"},
    "dl:scripts": {"name": "Scripts", "help": "Script and shortcut files that run when opened (.js, .vbs, .ps1, .bat, .hta, .lnk)"},
    "dl:disk_images": {"name": "Disk images", "help": "Disk images that open like a drive (.iso, .img, .vhd)"},
    "dl:encrypted": {"name": "Password-protected archives", "help": "Encrypted .zip files, which virus scanners cannot look inside"},
}


def label(category: str) -> str | None:
    """"dl:programs" -> "Download: Programs", else None."""
    k = KINDS.get(category or "")
    return "Download: " + k["name"] if k else None


def _builtin() -> dict:
    try:
        with open(FILE) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    return {"trusted": [{"vendor": v.get("vendor", ""), "names": [n.lower() for n in v.get("names", [])]}
                        for v in d.get("trusted", []) if isinstance(v, dict)],
            "never": [n.lower() for n in d.get("never", []) if isinstance(n, str)]}


def _local() -> dict:
    try:
        with open(LOCAL) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    return {k: [x for x in d.get(k, []) if isinstance(x, str)] for k in ("add", "remove")}


def _risky(site: str, never: list[str]) -> bool:
    return any(site == n or site.endswith("." + n) for n in never)


def state() -> dict:
    b, loc = _builtin(), _local()
    sites = [{"site": n, "vendor": v["vendor"], "built_in": True, "on": n not in loc["remove"]}
             for v in b["trusted"] for n in v["names"]]
    sites += [{"site": n, "vendor": "", "built_in": False, "on": True, "risky": _risky(n, b["never"])}
              for n in loc["add"]]
    return {"kinds": KINDS, "sites": sites, "never": b["never"]}


router = APIRouter(prefix="/api/downloads")


@router.get("")
def get_downloads(user: str = Depends(current_user)):
    return state()


class TrustedIn(BaseModel):
    add: list[str] = Field(default_factory=list, max_length=500)  # the admin's own sites (the whole list)
    remove: list[str] = Field(default_factory=list, max_length=500)  # built-in sites taken off
    force: bool = False  # add sites where anyone can upload files anyway


@router.put("/trusted")
def put_trusted(body: TrustedIn, user: str = Depends(admin_user)):
    from .policy import RELOAD, _domain
    b = _builtin()
    builtin = {n for v in b["trusted"] for n in v["names"]}
    add = list(dict.fromkeys(_domain(x) for x in body.add if x.strip()))
    add = [x for x in add if x not in builtin]
    remove = sorted({x.strip().lower() for x in body.remove} & builtin)
    risky = [x for x in add if _risky(x, b["never"])]
    if risky and not body.force:
        raise HTTPException(409, "Anyone can upload files to " + ", ".join(risky) + ": downloads from there would "
                                 "skip the download rules (and the virus scan). Add anyway only if you are sure.")
    before = _local()
    d = {"add": add, "remove": remove}
    os.makedirs(os.path.dirname(LOCAL) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(LOCAL) or ".", prefix=".downloads-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1)
    os.chmod(tmp, 0o644)
    os.replace(tmp, LOCAL)
    r = subprocess.run(RELOAD, capture_output=True, text=True, timeout=30)
    if d != before:
        audit(user, "settings", what="trusted-downloads", added=sorted(set(add) - set(before["add"])),
              removed=sorted(set(before["add"]) - set(add)), builtin_off=remove, risky=risky)
    if r.returncode != 0:
        raise HTTPException(500, "Saved, but the filter did not reload: " + r.stderr.strip()[-300:])
    return state()
