"""Settings, Network, "How this box is connected": in line (the bridge), gateway on a stick, DNS server or watch only.

MODE (JSON): {"mode": ...}; missing means in line, the way every box worked before.
DNS_CONF (JSON, read by the filter every few seconds; see dnsfilter/src/dnsserver.rs): enabled, upstream, allow.
DNS_STATUS (JSON, written by the filter): whether the DNS server is listening, and how many questions it answered.

In this release DNS server mode works; gateway on a stick and watch only are listed but not available yet.
"""
import ipaddress
import json
import os
import tempfile

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import admin_user, any_user, audit

ROOT = os.environ.get("WSA_ROOT", "")
MODE = os.environ.get("WSA_MODE_CONF", ROOT + "/etc/wsa/mode.json")
DNS_CONF = os.environ.get("WSA_DNS_SERVER_CONF", ROOT + "/etc/wsa/dnsserver.json")
DNS_STATUS = os.environ.get("WSA_DNS_SERVER_STATUS", "/run/wsa/dnsserver.json")
RESOLV = ROOT + "/etc/resolv.conf"
MODES = ("inline", "gateway", "dns", "watch")
AVAILABLE = ("inline", "dns")
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8",
           "fc00::/7", "fe80::/10", "::1/128"]

router = APIRouter(prefix="/api/settings/connection")


def _json(path: str) -> dict:
    try:
        with open(path) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(path: str, data: dict) -> None:
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".conn-")
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def mode() -> str:
    m = _json(MODE).get("mode")
    return m if m in MODES else "inline"


def _resolvers() -> list[str]:
    """The DNS servers this box itself uses: the natural ones to pass questions on to."""
    out = []
    try:
        with open(RESOLV) as f:
            for line in f:
                x = line.split()
                if len(x) >= 2 and x[0] == "nameserver":
                    try:
                        a = ipaddress.ip_address(x[1].split("%")[0])
                    except ValueError:
                        continue
                    if not a.is_loopback and not a.is_unspecified:
                        out.append(str(a))
    except OSError:
        pass
    return out


def _address() -> str | None:
    """The box's management address (what devices are told to use as their DNS server)."""
    from . import settings
    try:
        s = settings.system()
        a = s.current(s.mgmt_iface())["address"]
        return a.split("/")[0] if a else None
    except Exception:  # noqa: BLE001 (no network yet, or no settings helper: just not shown)
        return None


@router.get("")
def get_connection(user: str = Depends(any_user)):
    conf = _json(DNS_CONF)
    up = [a for a in conf.get("upstream", []) if isinstance(a, str)]
    st = _json(DNS_STATUS)
    return {"mode": mode(), "available": list(AVAILABLE), "address": _address(),
            "dns": {"upstream": up, "suggested": _resolvers(),
                    "status": {k: st.get(k) for k in ("listening", "error", "answered", "failed", "refused", "since")}
                    if st else None}}


class ConnIn(BaseModel):
    mode: str = Field(pattern="^(inline|gateway|dns|watch)$")
    upstream: list[str] = Field(default_factory=list, max_length=4)


@router.put("")
def put_connection(body: ConnIn, user: str = Depends(admin_user)):
    if body.mode not in AVAILABLE:
        raise HTTPException(422, "That way of connecting the box is not available yet.")
    up = []
    for a in body.upstream:
        a = a.strip()
        if not a:
            continue
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            raise HTTPException(422, f"{a} is not an IP address.")
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            raise HTTPException(422, f"{a} cannot be a DNS server to ask.")
        if str(ip) == _address():
            raise HTTPException(422, f"{a} is this box: questions would go round in a loop.")
        if str(ip) not in up:
            up.append(str(ip))
    if body.mode == "dns" and not up:
        up = [a for a in _resolvers() if a != _address()]
        if not up:
            raise HTTPException(422, "Enter the DNS servers to pass questions on to (your domain controllers or router).")
    before = mode()
    _write(DNS_CONF, {"enabled": body.mode == "dns", "upstream": up, "allow": PRIVATE})
    _write(MODE, {"mode": body.mode})
    audit(user, "connection-mode", mode=body.mode, before=before, upstream=up)
    return get_connection(user)
