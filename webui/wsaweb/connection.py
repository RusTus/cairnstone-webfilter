"""Settings, Network, "How this box is connected": in line (the bridge), gateway on a stick, DNS server or watch only.

MODE (JSON): {"mode": ...}; missing means in line, the way every box worked before.
DNS_CONF (JSON, read by the filter every few seconds; see dnsfilter/src/dnsserver.rs): enabled, upstream, allow.
DNS_STATUS (JSON, written by the filter): whether the DNS server is listening, and how many questions it answered.

Gateway on a stick: the root helper (wsa-system gateway on|off) turns forwarding, the address rewrite and the filter
rules for the one port on and off; the DNS server is on too (devices would otherwise ask the router or the domain
controllers directly and the box would never see the names).

Watch only: a switch mirror (SPAN) port copies the network's traffic to one of the box's other ports; the filter reads
the copies (WATCH_CONF, see dnsfilter/src/watch.rs) and logs what it would block. Nothing can be blocked.
CAPTURE (lan=PORT) tells intrusion detection which port to watch when there is no bridge (watch only, gateway).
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
WATCH_CONF = os.environ.get("WSA_WATCH_CONF", ROOT + "/etc/wsa/watch.json")
CAPTURE = os.environ.get("WSA_CAPTURE_CONF", ROOT + "/etc/wsa/capture.env")
RESOLV = ROOT + "/etc/resolv.conf"
MODES = ("inline", "gateway", "dns", "watch")
AVAILABLE = MODES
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


def _mgmt() -> str | None:
    from . import settings
    try:
        return settings.system().mgmt_iface()
    except Exception:  # noqa: BLE001
        return None


def _gateway_on() -> bool:
    return os.path.exists(ROOT + "/etc/wsa/gateway.nft")


def _watch_ports() -> list[dict]:
    """Ports a mirror port can be plugged into: not the management port, not in the bridge."""
    from . import health
    return [{"name": p["name"], "link": p["link"], "speed": p["speed"]} for p in health.ports()
            if p["role"] not in ("mgmt", "wan", "lan") and not p["in_bridge"]]


def _capture(port: str | None) -> None:
    """Which port intrusion detection watches when there is no bridge; restarts it if it is running."""
    old = None
    try:
        with open(CAPTURE) as f:
            old = f.read()
    except OSError:
        pass
    new = f"lan={port}\nlan2=\n" if port else None   # (lan2= blank: no second bridge pair to watch)
    if new == old:
        return
    if new:
        d = os.path.dirname(CAPTURE) or "."
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".capture-")
        with os.fdopen(fd, "w") as f:
            f.write(new)
        os.chmod(tmp, 0o644)
        os.replace(tmp, CAPTURE)
    else:
        try:
            os.remove(CAPTURE)
        except OSError:
            pass
    from . import ids
    ids._ctl("try-restart", "--no-block", ids.SERVICE)


@router.get("")
def get_connection(user: str = Depends(any_user)):
    conf = _json(DNS_CONF)
    up = [a for a in conf.get("upstream", []) if isinstance(a, str)]
    st = _json(DNS_STATUS)
    w = _json(WATCH_CONF)
    return {"mode": mode(), "available": list(AVAILABLE), "address": _address(), "gateway_on": _gateway_on(),
            "bridge": os.path.isdir(os.path.join(os.environ.get("WSA_SYSFS", "/sys/class/net"), "br0", "bridge")),
            "dns": {"upstream": up, "suggested": _resolvers(),
                    "status": {k: st.get(k) for k in ("listening", "error", "answered", "failed", "refused", "since")}
                    if st else None},
            "watch": {"port": w.get("port") if isinstance(w.get("port"), str) else None, "ports": _watch_ports()}}


class ConnIn(BaseModel):
    mode: str = Field(pattern="^(inline|gateway|dns|watch)$")
    upstream: list[str] = Field(default_factory=list, max_length=4)
    port: str | None = Field(default=None, pattern="^[A-Za-z0-9_.-]{1,15}$")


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
    if body.mode == "inline" and not up:  # (kept for next time)
        up = [a for a in _json(DNS_CONF).get("upstream", []) if isinstance(a, str)]
    if body.mode in ("dns", "gateway") and not up:
        up = [a for a in _resolvers() if a != _address()]
        if not up:
            raise HTTPException(422, "Enter the DNS servers to pass questions on to (your domain controllers or router).")
    w = _json(WATCH_CONF)
    port = body.port or (w.get("port") if isinstance(w.get("port"), str) else None)
    if body.mode == "watch":
        names = [p["name"] for p in _watch_ports()]
        if not names:
            raise HTTPException(422, "There is no free port for the mirror copies: the box needs a second port "
                                     "that is not the management port and not in the bridge.")
        if port not in names:
            raise HTTPException(422, "Choose the port the switch's mirror port is plugged into.")
    before = mode()
    from . import settings
    if body.mode == "gateway" and before != "gateway":
        settings.helper("gateway", "on")  # refused (422) with the reason, e.g. a bridge is set up
    elif body.mode != "gateway" and (before == "gateway" or _gateway_on()):
        settings.helper("gateway", "off")
    _write(DNS_CONF, {"enabled": body.mode in ("dns", "gateway"), "upstream": up, "allow": PRIVATE})
    _write(WATCH_CONF, {"enabled": body.mode == "watch", "port": port or ""})
    _capture(port if body.mode == "watch" else _mgmt() if body.mode == "gateway" else None)
    _write(MODE, {"mode": body.mode})
    audit(user, "connection-mode", mode=body.mode, before=before, upstream=up,
          **({"port": port} if body.mode == "watch" else {}))
    return get_connection(user)
