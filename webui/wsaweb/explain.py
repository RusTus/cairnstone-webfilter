"""Why a site was blocked (or allowed) for a device: the filter's own step-by-step answer (`explain` on its local
socket, the same code that decides), with what only the web interface knows added - who is signed in and which
name pattern matched, the line in the category list and where that list comes from, and the line in the group's
Always allow / Always block list."""
import ipaddress
import json
import os
import re
import socket
import threading

from fastapi import APIRouter, Depends, HTTPException

from .auth import any_user

DNS_SOCKET = os.environ.get("WSA_DNS_SOCKET", "/run/wsa/dns.sock")
router = APIRouter(prefix="/api/explain")
_cache: dict = {}
_cache_lock = threading.Lock()


def _socket(line: str) -> dict:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(3)
            s.connect(DNS_SOCKET)
            s.sendall(f"{line}\n".encode())
            return json.loads(s.makefile().readline() or "{}")
    except (OSError, ValueError):
        raise HTTPException(503, "The filter is not answering, so it cannot say why. Is it running? (Status page)")


def ask(client: str, name: str) -> dict:
    d = _socket(f"explain {client} {name}")
    if "error" in d or "verdict" not in d:
        raise HTTPException(503, "The filter is an older version without this; update the box.")
    return d


def list_line(category: str, entry: str) -> int | None:
    """Line number of `entry` in the downloaded category list (cached while the file is unchanged)."""
    from .status import LISTS_DIR
    path = os.path.join(LISTS_DIR, category + ".txt")
    try:
        mtime = os.stat(path).st_mtime
    except OSError:
        return None
    key = (path, mtime, entry)
    with _cache_lock:
        if key in _cache:
            return _cache[key]
    pat = re.compile(rb"(?mi)^[ \t]*(?:\S+[ \t]+)?(?:\|\|)?" + re.escape(entry.encode()) + rb"\.?\^?[ \t]*(?:[#!].*)?\r?$")
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    m = pat.search(data)
    line = data.count(b"\n", 0, m.start()) + 1 if m else None
    with _cache_lock:
        if len(_cache) > 500:
            _cache.clear()
        _cache[key] = line
    return line


def sources(category: str) -> list[str]:
    from . import lists
    try:
        with open(lists.CONF) as f:
            return lists.parse(f.read()).get(category, {}).get("sources", [])
    except OSError:
        return []


def own_line(group: str, key: str, entry: str) -> int | None:
    """Line of `entry` in the group's Always allow / Always block list on the Policy page."""
    from .policy import _read
    try:
        cfg, _ = _read()
    except HTTPException:
        return None
    for g in cfg.get("group", []):
        if g.get("name") == group:
            items = [x.strip().lower().rstrip(".") for x in g.get(key, [])]
            return items.index(entry) + 1 if entry in items else None
    return None


def _site(name: str) -> str:
    name = name.strip().lower().rstrip(".")
    for pre in ("https://", "http://"):
        name = name.removeprefix(pre)
    name = name.split("/")[0].split(":")[0]
    if not re.fullmatch(r"[a-z0-9_.-]{1,253}", name) or "." not in name:
        raise HTTPException(422, "Not a site name.")
    return name


def _lines(group: str | None, steps: list[dict]) -> None:
    """Adds the line number of each matched entry (own lists and category lists)."""
    for st in steps:
        if st.get("step") in ("allow", "deny") and st.get("entry") and group:
            st["line"] = own_line(group, st["step"], st["entry"])
        if st.get("step") == "categories" and st.get("entry") and st.get("category"):
            st["line"] = list_line(st["category"], st["entry"])
            st["sources"] = sources(st["category"])
        if st.get("step") == "doh" and st.get("entry") and st.get("source") == "doh list":
            st["line"] = list_line("doh", st["entry"])


@router.get("/all")
def explain_all(name: str, user: str = Depends(any_user)):
    """What every policy group would do with a site (no particular device)."""
    name = _site(name)
    d = _socket(f"explain-all {name}")
    if "error" in d or "groups" not in d:
        raise HTTPException(503, "The filter is an older version without this; update the box.")
    for g in d["groups"]:
        _lines(g.get("group"), g.get("steps", []))
    return d


@router.get("")
def explain(client: str, name: str, user: str = Depends(any_user)):
    try:
        client = str(ipaddress.ip_address(client))
    except ValueError:
        raise HTTPException(422, "Not a device address.")
    name = name.strip().lower().rstrip(".")
    if not re.fullmatch(r"[a-z0-9_.-]{1,253}", name) or "." not in name:
        raise HTTPException(422, "Not a site name.")
    d = ask(client, name)
    from . import users
    from .devices import Ident
    d["client"] = client
    if d.get("through"):  # passing through: another site's, or on the don't-filter list
        from . import sites
        others, own = sites.nets()
        d["through_site"] = bool(sites.at_other_site(client, others, own))
    d["who"] = users.why_assigned(client)
    ident = Ident()
    d["device"] = ident.admin_name(client) or ident.auto_name(client)
    _lines(d.get("group"), d.get("steps", []))
    return d
