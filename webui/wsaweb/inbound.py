"""What is open to the internet: devices inside that receive connections started from the internet side of the
bridge (a port forward / VIP on the firewall). The filter counts them (dnsfilter/src/inbound.rs) and writes
/run/wsa/inbound.json every minute; here they are kept across restarts (first seen, total), named (device and
service) and flagged when the service is one that should rarely face the internet (Remote Desktop, file sharing,
databases...). An administrator can mark a line as expected (the mail server's port 25) so it shows quietly.
"""
import json
import os
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, current_user

router = APIRouter(prefix="/api/inbound")
RUN = os.environ.get("WSA_INBOUND", "/run/wsa/inbound.json")
FILE = os.path.join(STATE_DIR, "inbound.json")
_LOCK = threading.Lock()
KEEP = 90 * 86400

# port -> (service, risky: rarely meant to face the internet; worth a look)
SERVICES = {
    ("tcp", 20): ("FTP data", True), ("tcp", 21): ("FTP", True), ("tcp", 22): ("SSH", True), ("tcp", 23): ("Telnet", True),
    ("tcp", 25): ("Mail (SMTP)", False), ("tcp", 53): ("DNS", True), ("udp", 53): ("DNS", True),
    ("tcp", 80): ("Web (HTTP)", False), ("tcp", 110): ("Mail (POP3)", True), ("tcp", 135): ("Windows RPC", True),
    ("tcp", 139): ("Windows file sharing", True), ("udp", 161): ("SNMP", True), ("tcp", 143): ("Mail (IMAP)", True),
    ("tcp", 389): ("Directory (LDAP)", True), ("tcp", 443): ("Web (HTTPS)", False), ("udp", 443): ("Web (QUIC)", False),
    ("tcp", 445): ("Windows file sharing (SMB)", True), ("udp", 500): ("VPN (IPsec)", False),
    ("tcp", 465): ("Mail (SMTPS)", False), ("tcp", 587): ("Mail submission", False), ("tcp", 636): ("Directory (LDAPS)", True),
    ("tcp", 993): ("Mail (IMAPS)", False), ("tcp", 995): ("Mail (POP3S)", False), ("udp", 1194): ("VPN (OpenVPN)", False),
    ("tcp", 1194): ("VPN (OpenVPN)", False), ("tcp", 1433): ("SQL Server", True), ("udp", 1900): ("UPnP", True),
    ("tcp", 1723): ("VPN (PPTP, old)", True), ("tcp", 3306): ("MySQL", True), ("tcp", 3389): ("Remote Desktop", True),
    ("udp", 3389): ("Remote Desktop", True), ("udp", 4500): ("VPN (IPsec)", False), ("tcp", 5060): ("Phones (SIP)", False),
    ("udp", 5060): ("Phones (SIP)", False), ("tcp", 5061): ("Phones (SIP over TLS)", False), ("tcp", 5432): ("PostgreSQL", True),
    ("tcp", 5900): ("VNC remote control", True), ("tcp", 5985): ("Windows remote management", True),
    ("tcp", 5986): ("Windows remote management", True), ("tcp", 8080): ("Web (alternative port)", False),
    ("tcp", 8443): ("Web (alternative port)", False), ("tcp", 9100): ("Printer", True), ("udp", 51820): ("VPN (WireGuard)", False),
    ("tcp", 554): ("Camera video (RTSP)", True), ("tcp", 37777): ("Camera recorder", True), ("tcp", 8000): ("Camera / web", True),
}


def service(proto: str, port: int) -> tuple[str, bool]:
    return SERVICES.get((proto, port), ("", False))


def _load() -> dict:
    try:
        with open(FILE) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(d: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".inbound-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, FILE)


def refresh(now: int | None = None) -> dict:
    """Merge the filter's counts (since it started) into the kept list. Returns the kept list."""
    now = now or int(time.time())
    try:
        with open(RUN) as f:
            run = json.load(f).get("open", [])
    except (OSError, ValueError, AttributeError):
        run = []
    with _LOCK:
        d = _load()
        seen = d.setdefault("seen", {})
        for r in run if isinstance(run, list) else ():
            try:
                k = f'{r["ip"]}|{r["proto"]}|{int(r["port"])}'
                c, first, last = int(r["count"]), int(r["first"]), int(r["last"])
            except (KeyError, TypeError, ValueError):
                continue
            e = seen.setdefault(k, {"first": first, "last": last, "total": 0, "rt": 0, "sources": []})
            # the filter's count starts again at 0 when it restarts
            same_run = c >= e["rt"] and first == e.get("rt_first", first)
            e["total"] += c - e["rt"] if same_run else c
            e["rt"], e["rt_first"] = c, first
            e["first"], e["last"] = min(e["first"], first), max(e["last"], last)
            e["sources"] = ([s for s in r.get("sources", []) if isinstance(s, str)] + e["sources"])
            e["sources"] = list(dict.fromkeys(e["sources"]))[:5]
        for k in [k for k, e in seen.items() if now - e["last"] > KEEP]:
            del seen[k]
        if run:
            _save(d)
        return d


def collect(days: int) -> dict:
    from .devices import Ident
    d = refresh()
    since = int(time.time()) - days * 86400
    ident = Ident()
    known = d.get("known", {})
    rows = []
    for k, e in d.get("seen", {}).items():
        if e["last"] < since:
            continue
        ip, proto, port = k.rsplit("|", 2)
        name, risky = service(proto, int(port))
        rows.append({"ip": ip, "proto": proto, "port": int(port), "service": name, "risky": risky,
                     "first": e["first"], "last": e["last"], "count": e["total"], "sources": e["sources"],
                     "known": known.get(k), "name": ident.admin_name(ip) or ident.auto_name(ip), "user": ident.user(ip)})
    rows.sort(key=lambda r: (bool(r["known"]), not r["risky"], -r["last"]))
    return {"open": rows, "days": days, "watching": os.path.exists(RUN)}


@router.get("")
def get_inbound(days: int = Query(30, ge=1, le=90), user: str = Depends(current_user)):
    return collect(days)


class Known(BaseModel):
    ip: str = Field(min_length=2, max_length=45)
    proto: str = Field(pattern="^(tcp|udp)$")
    port: int = Field(ge=1, le=65535)
    known: bool = True
    note: str = Field("", max_length=120)


@router.post("/known")
def mark_known(body: Known, user: str = Depends(admin_user)):
    """Expected (the mail server's port 25): shown quietly at the bottom; known=false undoes it."""
    from .auth import audit
    k = f"{body.ip}|{body.proto}|{body.port}"
    with _LOCK:
        d = _load()
        kn = d.setdefault("known", {})
        if body.known:
            kn[k] = {"user": user, "t": int(time.time()), "note": body.note.strip()}
        elif kn.pop(k, None) is None:
            raise HTTPException(404, "That is not marked as expected.")
        _save(d)
    audit(user, "inbound-known" if body.known else "inbound-unknown", target=k)
    return {"ok": True}
