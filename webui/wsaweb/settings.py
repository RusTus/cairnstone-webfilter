"""Settings page: the box's time (time zone, time servers) and the management port's network settings (DHCP or a
fixed address, gateway, DNS servers, host name).

Reading is done here; changes go through the root helper tools/wsa-system (run with systemd-run, outside this
service's sandbox). A network change undoes itself after two minutes unless it is kept from the new address.
"""
import datetime
import importlib.machinery
import ipaddress
import importlib.util
import json
import os
import shlex
import socket
import subprocess
import time
import zoneinfo

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import webconf
from .auth import admin_user, any_user, audit

_here = os.path.dirname(os.path.abspath(__file__))
TOOL = os.environ.get("WSA_SYSTEM_BIN") or next(
    (x for x in ("/usr/local/sbin/wsa-system", os.path.join(_here, "..", "..", "tools", "wsa-system")) if os.path.exists(x)),
    "/usr/local/sbin/wsa-system")
# run now and wait (time, host name, checks), and run a moment later (a network change cuts this connection)
NOW = shlex.split(os.environ.get("WSA_SYSTEM_RUN", "systemd-run --wait --pipe --collect --quiet"))
LATER = shlex.split(os.environ.get("WSA_SYSTEM_LATER", "systemd-run --collect --quiet --on-active=2"))
TIMEDATECTL = shlex.split(os.environ.get("WSA_TIMEDATECTL", "timedatectl"))
ROOT = os.environ.get("WSA_ROOT", "")
WEB_PORT = int(os.environ.get("WSA_WEB_PORT", "8443"))

router = APIRouter(prefix="/api/settings")
_sys = None


def system():
    """The helper's own module (to read the settings the same way it changes them)."""
    global _sys
    if _sys is None:
        loader = importlib.machinery.SourceFileLoader("wsa_system", TOOL)
        spec = importlib.util.spec_from_loader("wsa_system", loader)
        _sys = importlib.util.module_from_spec(spec)
        loader.exec_module(_sys)
    return _sys


def helper(*args: str, later: bool = False) -> str:
    cmd = [*(LATER if later else NOW), TOOL, *args]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.SubprocessError) as e:
        raise HTTPException(500, f"Could not run the settings helper: {e}")
    if r.returncode:
        msg = (r.stderr or r.stdout).strip().splitlines()
        msg = msg[-1] if msg else "failed"
        raise HTTPException(422 if r.returncode == 2 else 500, msg.removeprefix("Error: ").capitalize())
    return r.stdout


def _show(*args: str) -> dict:
    try:
        out = subprocess.run([*TIMEDATECTL, *args], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def _read(path: str) -> str:
    try:
        with open(ROOT + path) as f:
            return f.read()
    except OSError:
        return ""


# ---- time ----
@router.get("/time")
def get_time(user: str = Depends(any_user)):
    t = _show("show")
    sync = _show("show-timesync", "-p", "ServerName", "-p", "ServerAddress", "-p", "NTPMessage")
    ntp = []
    for line in _read(system().TIMESYNCD_CONF).splitlines():
        if line.strip().startswith("NTP="):
            ntp = line.split("=", 1)[1].split()
    tzone = t.get("Timezone") or (os.path.realpath(ROOT + "/etc/localtime").split("zoneinfo/")[-1]) or "UTC"
    try:
        local = datetime.datetime.now(zoneinfo.ZoneInfo(tzone))
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        local = datetime.datetime.now(datetime.timezone.utc)
    return {"zone": tzone, "now": int(time.time()), "local": local.strftime("%Y-%m-%d %H:%M"),
            "utc_offset": local.strftime("%z"),
            "ntp": ntp, "ntp_on": t.get("NTP") == "yes", "synced": t.get("NTPSynchronized") == "yes",
            "server": sync.get("ServerName") or sync.get("ServerAddress") or "",
            "zones": sorted(z for z in zoneinfo.available_timezones() if "/" in z and not z.startswith(("Etc/", "SystemV/")))
            + ["UTC"]}


class TimeIn(BaseModel):
    zone: str = Field(max_length=64)
    ntp: list[str] = Field(default_factory=list, max_length=8)  # empty: the standard (Debian) servers


@router.put("/time")
def put_time(body: TimeIn, user: str = Depends(admin_user)):
    before = get_time(user)
    servers = [s.strip() for s in body.ntp if s.strip()]
    args = ["time", "--zone", body.zone] + (["--ntp", " ".join(servers)] if servers else ["--ntp-default"])
    helper(*args)
    audit(user, "settings", what="time", zone=body.zone, ntp=servers or "standard",
          before={"zone": before["zone"], "ntp": before["ntp"] or "standard"})
    return get_time(user)


# ---- network ----
def _pending() -> dict | None:
    raw = _read(system().PENDING)
    if not raw:
        return None
    try:
        d = json.loads(raw)
    except ValueError:
        return None
    d["left"] = max(0, d.get("deadline", 0) - int(time.time()))
    return d


@router.get("/network")
def get_network(user: str = Depends(any_user)):
    s = system()
    out = {"hostname": socket.gethostname(), "pending": _pending(), "port": WEB_PORT}
    try:
        iface = s.mgmt_iface()
    except s.Refused:
        return {**out, "iface": None, "managed": False, "error": "No default route: the management port is not known."}
    if iface == "br0" and "mgmt=" in _read("/etc/wsa/bridge"):
        out["on_bridge"] = True
    cur = s.current(iface)
    try:
        _, text, i, j = s.find_stanza(iface)
        lines = text.splitlines()
        mode, managed = lines[i].split()[3], True
        if mode == "static":  # what is configured (the live address can lag behind, or be on trial)
            opts = dict((x.split() + [""])[:2] for x in lines[i + 1:j] if x.strip() and not x.strip().startswith("#"))
            addr = opts.get("address", "")
            if addr and "/" not in addr and opts.get("netmask"):
                try:
                    addr = str(ipaddress.ip_interface(f"{addr}/{opts['netmask']}"))
                except ValueError:
                    pass
            cur = {"address": addr or cur["address"], "gateway": opts.get("gateway") or cur["gateway"]}
    except s.Refused:
        mode, managed = "other", False
    resolv = ROOT + "/etc/resolv.conf"
    rtext = _read("/etc/resolv.conf")
    dns = [line.split()[1] for line in rtext.splitlines()
           if line.startswith("nameserver ") and len(line.split()) > 1]
    srch = s.search_line(rtext)
    return {**out, "iface": iface, "managed": managed, "mode": mode, "address": cur["address"], "gateway": cur["gateway"],
            "dns": dns, "dns_managed_elsewhere": os.path.islink(resolv),
            "domain": s.own_domain(), "search": srch.split()[1:] if srch else [], **s.all_addresses(iface),
            "selfcheck": not os.path.exists(ROOT + s.NETCHECK_OFF)}


class NetIn(BaseModel):
    hostname: str = Field(max_length=63)
    mode: str = Field(pattern="^(dhcp|static)$")
    address: str = Field("", max_length=43)
    gateway: str = Field("", max_length=39)
    dns: list[str] = Field(default_factory=list, max_length=3)
    domain: str | None = Field(None, max_length=253)
    search: list[str] | None = Field(None, max_length=6)
    selfcheck: bool | None = None


@router.put("/network")
def put_network(body: NetIn, user: str = Depends(admin_user)):
    cur = get_network(user)
    changed = []
    if body.hostname != cur["hostname"]:
        helper("hostname", body.hostname)
        changed.append("hostname")
    if body.domain is not None or body.search is not None:
        dom = (body.domain if body.domain is not None else cur.get("domain", "")).strip().lower().rstrip(".")
        srch = [x.strip().lower().rstrip(".") for x in (body.search if body.search is not None else cur.get("search", []))
                if x.strip()]
        if dom != cur.get("domain", "") or srch != cur.get("search", []):
            helper("domain", "--name", dom, "--search", " ".join(srch))
            changed.append("domain")
    if body.selfcheck is not None and body.selfcheck != cur.get("selfcheck", True):
        helper("net-check-set", "on" if body.selfcheck else "off")
        changed.append("self-check " + ("on" if body.selfcheck else "off"))
    dns = [d.strip() for d in body.dns if d.strip()]
    net_changed = body.mode != cur.get("mode") or (body.mode == "static" and (
        body.address != (cur.get("address") or "") or body.gateway != (cur.get("gateway") or "") or dns != cur.get("dns")
        or len(cur.get("v4") or []) > 1))  # a stray second address (a DHCP client left running): set the port up again
    result = {"changed": changed, "network": False}
    if net_changed:
        if not cur.get("managed"):
            raise HTTPException(409, "This box's management port is set up by something other than Debian's network "
                                     "settings (ifupdown), so it cannot be changed here.")
        args = ["net-apply", "--mode", body.mode]
        if body.mode == "static":
            args += ["--address", body.address, "--gateway", body.gateway] + (["--dns", " ".join(dns)] if dns else [])
        helper(*args, "--check")
        helper(*args, later=True)
        changed.append("network")
        new_ip = body.address.split("/")[0] if body.mode == "static" else None
        result.update(network=True, new_ip=new_ip, undo_secs=system().UNDO_SECS)
    if changed:
        audit(user, "settings", what="network", changed=changed, mode=body.mode, address=body.address or None,
              gateway=body.gateway or None, dns=dns or None, hostname=body.hostname, domain=body.domain, search=body.search,
              before={k: cur.get(k) for k in ("mode", "address", "gateway", "dns", "hostname", "domain", "search")})
    return result


@router.post("/network/keep")
def keep_network(user: str = Depends(admin_user)):
    helper("net-keep")
    audit(user, "settings", what="network kept")
    return get_network(user)


@router.post("/network/undo")
def undo_network(user: str = Depends(admin_user)):
    if not _pending():
        raise HTTPException(409, "No network change is waiting.")
    helper("net-revert", later=True)
    audit(user, "settings", what="network undone")
    return {"ok": True}


# ---- the web interface: port, who may open it, sign-in sessions ----
def _web_pending() -> dict | None:
    raw = _read(system().WEB_PENDING)
    if not raw:
        return None
    try:
        d = json.loads(raw)
    except ValueError:
        return None
    d["left"] = max(0, d.get("deadline", 0) - int(time.time()))
    return d


@router.get("/pending")
def get_pending(user: str = Depends(any_user)):
    """Changes on trial (for the banner on every page)."""
    return {"network": _pending(), "web": _web_pending()}


@router.get("/web")
def get_web(request: Request, user: str = Depends(any_user)):
    c = webconf.load()
    return {"port": WEB_PORT, "configured_port": system().web_port_now(), "allow": c["allow"],
            "idle_minutes": c["idle_minutes"], "session_hours": c["session_hours"],
            "idle_choices": webconf.IDLE_CHOICES, "session_choices": webconf.SESSION_CHOICES,
            "client": request.client.host if request.client else "", "pending": _web_pending()}


class WebIn(BaseModel):
    port: int = Field(ge=1, le=65535)
    allow: list[str] = Field(default_factory=list, max_length=50)
    idle_minutes: int
    session_hours: int


@router.put("/web")
def put_web(body: WebIn, request: Request, user: str = Depends(admin_user)):
    before = get_web(request, user)
    if body.idle_minutes not in webconf.IDLE_CHOICES or body.session_hours not in webconf.SESSION_CHOICES:
        raise HTTPException(422, "Pick the times from the lists.")
    nets = []
    for n in (x.strip() for x in body.allow):
        if not n:
            continue
        try:
            nets.append(str(ipaddress.ip_network(n, strict=False)))
        except ValueError:
            raise HTTPException(422, f"Not an address or network: {n}")
    client = before["client"]
    if nets:
        try:
            a = ipaddress.ip_address(client)
            a = getattr(a, "ipv4_mapped", None) or a
        except ValueError:
            a = None
        if a is None or (not a.is_loopback and not any(a in ipaddress.ip_network(n) for n in nets)):
            raise HTTPException(422, f"You are connecting from {client}, which is not in the list: you would lock "
                                     "yourself out. Add it (or its network) first.")
    changed = {k: v for k, v in (("allow", nets), ("idle_minutes", body.idle_minutes), ("session_hours", body.session_hours))
               if before[k] != v}
    if changed:
        webconf.save({"allow": nets, "idle_minutes": body.idle_minutes, "session_hours": body.session_hours})
    port = None
    if body.port != before["configured_port"]:
        helper("web-port", str(body.port), "--check")
        helper("web-port", str(body.port), later=True)
        port = body.port
    if changed or port:
        audit(user, "settings", what="web interface", changed=sorted(changed) + (["port"] if port else []), **changed,
              **({"port": port} if port else {}), before={k: before[k] for k in ("allow", "idle_minutes", "session_hours", "configured_port")})
    return {"saved": bool(changed), "port": port, "undo_secs": system().UNDO_SECS if port else None}


@router.post("/web/keep")
def keep_web(request: Request, user: str = Depends(admin_user)):
    helper("web-keep")
    audit(user, "settings", what="web port kept")
    return get_web(request, user)


@router.post("/web/undo")
def undo_web(user: str = Depends(admin_user)):
    if not _web_pending():
        raise HTTPException(409, "No port change is waiting.")
    helper("web-revert", later=True)
    audit(user, "settings", what="web port undone")
    return {"ok": True}


@router.get("/watchdog")
def get_watchdog(user: str = Depends(any_user)):
    return system().watchdog_status()


class WatchdogIn(BaseModel):
    on: bool


@router.put("/watchdog")
def put_watchdog(body: WatchdogIn, user: str = Depends(admin_user)):
    before = system().watchdog_status()
    out = json.loads(helper("watchdog", "on" if body.on else "off") or "{}")
    audit(user, "settings", what="watchdog " + ("on" if body.on else "off"), before=before["on"])
    return out
