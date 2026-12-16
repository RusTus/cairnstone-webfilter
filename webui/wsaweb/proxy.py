"""Settings, Proxy: proxy mode, for networks that set browsers to use a proxy (Group Policy, a PAC file or WPAD)
instead of, or as well as, filtering on the bridge. The proxy itself is part of the filter (wsa-dns), with the same
policy; it reads CONF every few seconds.

CONF (JSON, mode 644): enabled, port, allow (who may use it); for the browser setup file: address (what browsers
use to reach the proxy; "" = the address they fetched the file from), direct (sites that skip the proxy),
direct_local (plain names and private addresses skip it), fail_open (browsers go direct when the proxy does not
answer). Also blockpage (where blocked HTTP requests go) for the filter.
PAC (mode 644): the browser setup file, served by the proxy (/proxy.pac) and the block page (/wpad.dat), with
%ADDR% for the address the browser reached them on.
"""
import ipaddress
import json
import os
import re
import socket
import tempfile

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from .auth import admin_user, any_user, audit

CONF = os.environ.get("WSA_PROXY_CONF", "/etc/wsa/proxy.json")
PAC = os.environ.get("WSA_PROXY_PAC", "/etc/wsa/proxy.pac")
BLOCKPAGE_ENV = os.environ.get("WSA_BLOCKPAGE_ENV", "/etc/wsa/blockpage.env")
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
DEFAULTS = {"enabled": False, "port": 3128, "allow": PRIVATE, "address": "", "direct": [], "direct_local": True,
            "fail_open": True}
NAME = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
RESERVED = {8443: "the web interface", 8444: "the block page (inside the box)"}

router = APIRouter(prefix="/api/settings/proxy")


def load() -> dict:
    d = json.loads(json.dumps(DEFAULTS))
    try:
        with open(CONF) as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            d.update({k: raw[k] for k in DEFAULTS if k in raw and type(raw[k]) is type(DEFAULTS[k])})
    except (OSError, ValueError):
        pass
    return d


def _blockpage() -> str:
    port = "80"
    try:
        with open(BLOCKPAGE_ENV) as f:
            for line in f:
                if line.startswith("WSA_HTTP_PORT="):
                    port = line.split("=", 1)[1].strip().strip('"') or port
    except OSError:
        pass
    return f"127.0.0.1:{port}"


def _write(path: str, text: str) -> None:
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".proxy-")
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def pac(d: dict) -> str:
    """The browser setup file (a PAC file: JavaScript that browsers run for every address)."""
    where = d["address"] or "%ADDR%"
    if not re.fullmatch(r"[A-Za-z0-9.:\[\]%-]{1,260}", where) or "%" in where.replace("%ADDR%", ""):
        where = "%ADDR%"  # (the file is JavaScript every browser runs: only an address or a name ever goes in)
    proxy = f"PROXY {where}:{d['port']}" + ("; DIRECT" if d["fail_open"] else "")
    out = ["// Browser setup for this network's web filter (Settings, Proxy). Made by the web interface.",
           "function FindProxyForURL(url, host) {",
           "  host = host.toLowerCase();"]
    if d["direct_local"]:
        out.append('  if (isPlainHostName(host) || host == "localhost" || dnsDomainIs(host, ".local")) return "DIRECT";')
        nets = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                                    "169.254.0.0/16")]
        cond = " ||\n      ".join(f'isInNet(host, "{n.network_address}", "{n.netmask}")' for n in nets)
        out.append(f"  if (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host) && ({cond})) return \"DIRECT\";")
    for name in d["direct"]:
        if not NAME.match(name):
            continue
        out.append(f'  if (host == "{name}" || dnsDomainIs(host, ".{name}")) return "DIRECT";')
    out += [f'  return "{proxy}";', "}", ""]
    return "\n".join(out)


def save(d: dict) -> None:
    _write(PAC, pac(d))
    _write(CONF, json.dumps({**{k: d[k] for k in DEFAULTS}, "blockpage": _blockpage(), "pac_file": PAC}, indent=1))


def running(port: int) -> bool:
    """Does the proxy answer on this box (its own setup file request)?"""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1) as s:
            s.settimeout(1)
            s.sendall(b"GET /proxy.pac HTTP/1.0\r\n\r\n")
            return s.recv(16).startswith(b"HTTP/1.")
    except OSError:
        return False


def _host(request: Request) -> str:
    h = request.url.hostname or "127.0.0.1"
    return f"[{h}]" if ":" in h else h


@router.get("")
def get_proxy(request: Request, user: str = Depends(any_user)):
    d = load()
    host = d["address"] or _host(request)
    return {**d, "running": d["enabled"] and running(d["port"]), "pac_url": f"http://{host}:{d['port']}/proxy.pac",
            "wpad_url": "http://wpad.<your domain>/wpad.dat", "box": host}


class ProxyIn(BaseModel):
    enabled: bool = False
    port: int = Field(3128, ge=1024, le=65535)
    allow: list[str] = Field(default_factory=list, max_length=64)
    address: str = Field("", max_length=253)
    direct: list[str] = Field(default_factory=list, max_length=200)
    direct_local: bool = True
    fail_open: bool = True


@router.put("")
def put_proxy(body: ProxyIn, request: Request, user: str = Depends(admin_user)):
    d = body.model_dump()
    web = int(os.environ.get("WSA_WEB_PORT", "8443"))
    if d["port"] in {web, *RESERVED}:
        raise HTTPException(422, f"Port {d['port']} is used by the web interface. 3128 or 8080 are usual for a proxy.")
    nets = []
    for n in d["allow"]:
        try:
            nets.append(str(ipaddress.ip_network(n.strip(), strict=False)))
        except ValueError:
            raise HTTPException(422, f"Not a network or address: {n}")
    if d["enabled"] and not nets:
        raise HTTPException(422, "List the networks that may use the proxy (it must not be open to everyone).")
    if any(ipaddress.ip_network(n).prefixlen == 0 for n in nets):
        raise HTTPException(422, "0.0.0.0/0 or ::/0 would open the proxy to the whole internet. List your own networks.")
    d["allow"] = list(dict.fromkeys(nets))
    a = d["address"].strip().lower().strip("[]")
    if a:
        try:
            if "%" in a:  # (an IPv6 scope id can hold any character, and the address goes into JavaScript)
                raise ValueError
            ipaddress.ip_address(a)
        except ValueError:
            if not NAME.match(a):
                raise HTTPException(422, "The proxy's address must be a name like proxy.example.org or an IP address.")
        d["address"] = f"[{a}]" if ":" in a else a
    direct = []
    for x in d["direct"]:
        x = x.strip().lower().removeprefix("*.").strip(".")
        if not x:
            continue
        if not NAME.match(x):
            raise HTTPException(422, f"Not a site name: {x}")
        direct.append(x)
    d["direct"] = list(dict.fromkeys(direct))
    before = load()
    save(d)
    changed = sorted(k for k in DEFAULTS if before[k] != d[k])
    if changed:
        audit(user, "settings", what="proxy", changed=changed, **{k: d[k] for k in changed if k in ("enabled", "port")})
    return get_proxy(request, user)


@router.get("/pac")
def get_pac(request: Request, user: str = Depends(any_user)):
    d = load()
    return PlainTextResponse(pac(d).replace("%ADDR%", _host(request)))
