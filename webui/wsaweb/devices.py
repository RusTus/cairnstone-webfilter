"""Devices: what the detector learned, names the admin gives, the list of devices seen, one device's activity.

The timeline groups a device's lookups and connections into visits: everything for one site (its main
domain, so en.wikipedia.org and upload.wikimedia.org stay separate but www. and cdn. parts of one site
join) with no gap longer than VISIT_GAP.
"""
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .activity import BLOCKED, STORE, Event
from . import agentident, certreject, scanners, searches, users
from .auth import STATE_DIR, admin_user, current_user

NAMES_FILE = os.path.join(STATE_DIR, "devices.json")
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
VISIT_GAP = 10 * 60
router = APIRouter(prefix="/api/devices")
_LOCK = threading.Lock()
# second-level labels under a country code that are not a site by themselves (example.co.uk)
_SLD = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil", "nic", "sch"}


def site_of(host: str) -> str:
    """The main domain of a host name: www.bbc.co.uk -> bbc.co.uk, a.b.example.com -> example.com."""
    parts = host.lower().rstrip(".").split(".")
    if len(parts) <= 2 or all(p.isdigit() for p in parts):
        return host.lower()
    n = 3 if len(parts[-1]) == 2 and parts[-2] in _SLD else 2
    return ".".join(parts[-n:])


# ---- what the device detector learned (wsa-sense), by MAC address ----
SENSE_FILE = os.environ.get("WSA_SENSE_STATE", "/var/lib/wsa/sense/devices.json")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
PC_FRESH = 24 * 3600  # a domain computer name this recent wins over names the device announced (they can be old)
NAME_SOURCES = ("NetBIOS", "SMB", "DHCP", "DHCPv6", "DNS", "mDNS", "UPnP", "SNMP")
# opt-in identification (sense/wsaidentify.py): its answers, its on/off switch and "Identify again" requests
IDENTIFY_FILE = os.environ.get("WSA_IDENTIFY_STATE", os.path.join(os.path.dirname(SENSE_FILE), "identify.json"))
IDENTIFY_CONF = os.environ.get("WSA_IDENTIFY_CONF", "/etc/wsa/identify.conf")
IDENTIFY_AGAIN = os.environ.get("WSA_IDENTIFY_AGAIN", "/etc/wsa/identify-again")
PROC_ROUTE = os.environ.get("WSA_PROC_ROUTE", "/proc/net/route")
SYS_NET = os.environ.get("WSA_SYS_NET", "/sys/class/net")


def port_roles(second: bool = True) -> dict[str, str]:
    """Bridge port -> "wan" / "lan", from the bridge settings now (with a second pair's ports too, unless not)."""
    out = {}
    keys = ("wan", "lan", "wan2", "lan2") if second else ("wan", "lan")
    try:
        with open(os.environ.get("WSA_BRIDGE_CONF", "/etc/wsa/bridge")) as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                if k in keys and v:
                    out[v] = k.rstrip("2")
    except OSError:
        pass
    return out


def side_of(rec: dict, roles: dict[str, str] | None = None) -> str | None:
    """The side a device was heard on: from the port it came in on and that port's role now (so a WAN/LAN swap
    shows at once), else what the detector noted."""
    roles = port_roles() if roles is None else roles
    return roles.get(rec.get("port") or "") or rec.get("side")


def gateways() -> set[str]:
    """This box's default gateways (IPv4), from the kernel's routing table."""
    out = set()
    try:
        with open(PROC_ROUTE) as f:
            for line in list(f)[1:]:
                p = line.split()
                if len(p) > 2 and p[1] == "00000000" and p[2] != "00000000":
                    out.add(str(ipaddress.IPv4Address(bytes.fromhex(p[2])[::-1])))
    except (OSError, ValueError):
        pass
    return out


def own_macs() -> set[str]:
    """The hardware addresses of this box's own ports."""
    out = set()
    try:
        for n in os.listdir(SYS_NET):
            try:
                with open(os.path.join(SYS_NET, n, "address")) as f:
                    out.add(f.read().strip().lower())
            except OSError:
                pass
    except OSError:
        pass
    return out - {"00:00:00:00:00:00", ""}


def unnamed_why(d: dict, rec: dict, gw: set[str], mine: set[str], identify: bool) -> list[str]:
    """Likely reasons a device has no name (codes the web page explains), most telling first."""
    why = []
    if d.get("mac") and d["mac"].lower() in mine:
        why.append("this_box")
    if d["ip"] in gw:
        why.append("gateway")
    if rec.get("private_mac"):
        why.append("private")
    if not d.get("lookups"):
        why.append("quiet")
    if not d.get("mac"):
        why.append("no_mac")
    elif not identify:
        why.append("identify_off")
    return why or ["silent"]
_identify_cache: list = [None, None, {}]  # [sense mtime, identify mtime, merged devices]


def _load_devices(path: str) -> dict:
    with open(path) as f:
        return json.load(f).get("devices", {})


def merge_identified(rec: dict, idf: dict) -> dict:
    """A detector record with what identification learned added (names, Windows version, model...)."""
    rec = {**rec, "names": {k: list(v) for k, v in (rec.get("names") or {}).items()}}

    def name(n, src):
        if n and not n.replace(".", "").isdigit():
            rec["names"].setdefault(n, [])
            if src not in rec["names"][n]:
                rec["names"][n].append(src)
    nb, sm, dn, md, up, sn = (idf.get(k) or {} for k in ("netbios", "smb", "dns", "mdns", "upnp", "snmp"))
    name(nb.get("name"), "NetBIOS")
    name(sm.get("computer"), "SMB")
    name((dn.get("name") or "").split(".")[0], "DNS")
    name(md.get("name"), "mDNS")
    name(up.get("friendlyName"), "UPnP")
    name(sn.get("name"), "SNMP")
    model = " ".join(x for x in (up.get("manufacturer"), up.get("modelName"), up.get("modelNumber")) if x) or None
    rec["identified"] = {k: v for k, v in {
        "t": idf.get("t"), "found": idf.get("found"), "answered": sorted(k for k in ("dns", "netbios", "mdns", "upnp", "snmp", "smb") if idf.get(k)),
        "os": sm.get("os"), "version": sm.get("version"), "domain": sm.get("dns_domain") or sm.get("domain") or nb.get("domain"),
        "dns_name": sm.get("dns_name") or dn.get("name"), "model": model, "snmp": sn.get("descr"),
        "user": nb.get("user"), "services": md.get("services"), "server": up.get("server")}.items() if v}
    if sm.get("os") and not (rec.get("os") or "").startswith("Windows"):
        rec["os"], rec["kind"] = sm["os"], rec.get("kind") or "Computer"
    elif sm.get("os"):
        rec["os"] = sm["os"]
    hint = " ".join([sn.get("descr", ""), up.get("deviceType", ""), model or ""]).lower()
    if any(w in hint for w in ("printer", "jetdirect", "laserjet", "officejet", "mfp")):
        rec["kind"] = "Printer"
    elif any(w in hint for w in ("mediarenderer", "television", "tv")) and not rec.get("kind"):
        rec["kind"] = "TV / media"
    elif any(w in hint for w in ("switch", "router", "access point", "firewall")) and not rec.get("kind"):
        rec["kind"] = "Network device"
    return rec


def sense_devices() -> dict[str, dict]:
    try:
        m = os.path.getmtime(SENSE_FILE)
    except OSError:
        return {}
    try:
        mi = os.path.getmtime(IDENTIFY_FILE)
    except OSError:
        mi = None
    if _identify_cache[:2] != [m, mi]:
        try:
            sense = _load_devices(SENSE_FILE)
        except (OSError, ValueError):
            return _identify_cache[2]
        try:
            idf = _load_devices(IDENTIFY_FILE) if mi else {}
        except (OSError, ValueError):
            idf = {}
        _identify_cache[:] = [m, mi, {mac: merge_identified(r, idf[mac]) if mac in idf else r for mac, r in sense.items()}]
    return _identify_cache[2]


def announced_name(rec: dict | None) -> str | None:
    """A name the device gave itself: Windows/DHCP names first, then mDNS, then UPnP."""
    names = (rec or {}).get("names") or {}
    for src in NAME_SOURCES:
        for n, srcs in names.items():
            if src in srcs:
                return n
    return None


def best_name(rec: dict) -> str | None:
    """The detected name to show: a name the device gave itself, else a description of it."""
    n = announced_name(rec)
    if n:
        return n
    # no name announced: describe it ("Roku", "Example Printer Co. printer")
    kind, os_, maker = rec.get("kind"), rec.get("os"), rec.get("maker")
    if os_ and kind and kind not in ("Computer", "Phone", "Phone or tablet", "Tablet"):
        return os_
    if maker and kind:
        return f"{maker.split(',')[0]} {kind.lower()}"
    return os_ or kind


STALE_CARD = 3600


class Ident:
    """Address -> device: MAC (from the detector), admin name (saved by MAC when known), detected name."""

    def __init__(self):
        self.sense = sense_devices()
        self.mac_of: dict[str, str] = {}
        seen: dict[str, int] = {}
        for mac, rec in self.sense.items():
            for ip, t in (rec.get("ips") or {}).items():
                if t >= seen.get(ip, -1):
                    seen[ip], self.mac_of[ip] = t, mac
        # VPN tunnel addresses reach the bridge from the firewall, so they carry its hardware address: never name
        # them after it (vpnusers.py names them by the person who had the tunnel)
        from . import vpnusers
        self.vpn = vpnusers
        self.vpn_ips = {ip for ip in self.mac_of if vpnusers.is_vpn(ip)} | set(vpnusers._index())
        for ip in self.vpn_ips & set(self.mac_of):
            del self.mac_of[ip]
        self.saved = load_saved()
        self._binds: dict | None = None
        self._pcs: dict | None = None
        # a card last heard at an address well before a computer signed in there is not that computer's (a phone that
        # had the address earlier; the computer's own card is not always heard): not taken as the card there now
        for ip, (_, t) in self.computers().items():
            if ip in self.mac_of and t > seen[ip] + STALE_CARD:
                del self.mac_of[ip]

    def user(self, ip: str) -> str | None:
        """Who signed in at this address: the agent on the PC while it is fresh (agentident), else the domain
        controllers' logon while it is current."""
        from . import agentident
        a = agentident.at(ip, None, self.mac_of.get(ip), users._tunnel(ip, time.time()))
        if a is not None:
            u = agentident.the_user(a)
            if u or not a.get("users"):   # the one person signed in, or nobody (several: the logons decide)
                return u
        if self.vpn.is_vpn(ip):
            return self.vpn.user_at(ip)
        if self._binds is None:
            self._binds = users.bindings()
        b = self._binds.get(ip)
        if b and b.get("mac") and self.mac_of.get(ip) and self.mac_of[ip] != b["mac"]:
            return None   # another device (network card) is at the address now: not that person's
        return users.user_at(b)

    def admin_name(self, ip: str) -> str | None:
        if self.vpn.is_vpn(ip):
            return None
        mac = self.mac_of.get(ip)
        return (self.saved.get(mac) if mac else None) or self.saved.get(ip)

    def computers(self) -> dict[str, tuple[str, int]]:
        """Address -> (computer name, last sign-in), from the domain controllers (the computer's own account)."""
        if self._pcs is None:
            from .users import computer_names
            self._pcs = computer_names()
        return self._pcs

    def auto_name(self, ip: str) -> str | None:
        """The computer's name in the domain while it is fresh (it signs in at start-up and about every 10 hours,
        so a renamed computer shows its new name within hours); else a name the device gave itself; else an
        older domain name; else a description (maker and kind)."""
        from . import agentident
        mac = self.mac_of.get(ip)
        a = agentident.at(ip, None, mac, users._tunnel(ip, time.time()))
        if a and a.get("computer"):   # the agent on the PC, while it is fresh
            return a["computer"].upper()
        if self.vpn.is_vpn(ip):
            return self.vpn.label(ip)
        rec = self.sense.get(mac) if mac else None
        pc = self.computers().get(ip)
        if pc and time.time() - pc[1] <= PC_FRESH:
            return pc[0]
        return announced_name(rec) or (pc[0] if pc else None) or (best_name(rec) if rec else None)

    def record(self, ip: str) -> dict | None:
        mac = self.mac_of.get(ip)
        return self.sense.get(mac) if mac else None

    def name_maps(self) -> tuple[dict[str, str], dict[str, str]]:
        admin, auto = {}, {}
        for key, name in self.saved.items():
            if MAC_RE.match(key):
                rec = self.sense.get(key) or {}
                for ip in rec.get("ips") or {}:
                    if self.mac_of.get(ip) == key:
                        admin[ip] = name
            elif not self.vpn.is_vpn(key):
                admin.setdefault(key, name)
        for ip in set(self.mac_of) | set(self.computers()) | self.vpn_ips:
            n = self.auto_name(ip)
            if n:
                auto[ip] = n
        return admin, auto


# ---- IoT: things nobody signs in on (TVs, Chromecasts, printers, cameras), marked by MAC address ----
IOT_FILE = os.path.join(STATE_DIR, "iot.json")
IOT_KINDS = {"TV / media": "a TV or media player", "TV / speaker": "a TV or speaker", "Printer": "a printer",
             "Device": "an embedded device"}
IOT_MAKERS = {"camera": ("hikvision", "dahua", "axis comm", "reolink", "amcrest", "hanwha", "uniview", "arlo", "wyze",
                         "ring ", "ring,", "lorex", "ubiquiti"),
              "smart home device": ("sonos", "ecobee", "nest labs", "tuya", "espressif", "shelly", "signify", "philips lighting",
                                    "lutron", "ezviz", "tp-link kasa", "roku", "amazon technologies", "google, inc"),
              }


def load_iot() -> dict[str, dict]:
    """MAC -> {t, user}: devices an admin marked as IoT."""
    try:
        with open(IOT_FILE) as f:
            d = json.load(f)
        return {k: v for k, v in d.items() if MAC_RE.match(k) and isinstance(v, dict)}
    except (OSError, ValueError, AttributeError):
        return {}


def _save_iot(d: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".iot-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1, sort_keys=True)
    os.replace(tmp, IOT_FILE)


def iot_ips(ident: "Ident | None" = None) -> set[str]:
    """The current addresses of the devices marked as IoT."""
    marks = load_iot()
    if not marks:
        return set()
    ident = ident or Ident()
    return {ip for ip, mac in ident.mac_of.items() if mac in marks}


def iot_hint(rec: dict) -> str | None:
    """Why this device looks like IoT (a suggestion only: the admin decides), or None."""
    kind = rec.get("kind")
    if kind in IOT_KINDS:
        return f"Looks like {IOT_KINDS[kind]}" + (f" ({rec['os']})" if rec.get("os") and rec["os"] != "Embedded Linux" else "")
    maker = (rec.get("maker") or "").lower()
    for what, makers in IOT_MAKERS.items():
        if any(m in maker for m in makers) and kind not in ("Computer", "Phone", "Phone or tablet", "Tablet", "Watch"):
            return f"Made by {rec['maker'].split(',')[0]}: often a {what}"
    return None


# ---- names the admin gives (keyed by MAC address when the detector knows it, else by IP address) ----
def load_saved() -> dict[str, str]:
    try:
        with open(NAMES_FILE) as f:
            d = json.load(f)
        return {k: v["name"] for k, v in d.items() if isinstance(v, dict) and v.get("name")}
    except (OSError, ValueError):
        return {}


def _save_names(names: dict[str, str]) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".devices-")
    with os.fdopen(fd, "w") as f:
        json.dump({k: {"name": v} for k, v in sorted(names.items())}, f, indent=1)
    os.replace(tmp, NAMES_FILE)


def _ip(addr: str) -> str:
    try:
        return str(ipaddress.ip_address(addr.strip()))
    except ValueError:
        raise HTTPException(422, f'"{addr}" is not a device address.')


class Name(BaseModel):
    name: str = Field(max_length=64)


# ---- "Identify new devices" (off by default) ----
def identify_enabled() -> bool:
    try:
        with open(IDENTIFY_CONF) as f:
            return any(line.strip().lower() in ("enabled=yes", "enabled=true", "enabled=1") for line in f)
    except OSError:
        return False


def _audit(user: str, **what) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, **what}) + "\n")
    except OSError:
        pass


class IdentifySettings(BaseModel):
    enabled: bool


@router.get("/identify/settings")
def get_identify(user: str = Depends(current_user)):
    return {"enabled": identify_enabled()}


@router.put("/identify/settings")
def put_identify(body: IdentifySettings, user: str = Depends(current_user)):
    text = ("# Identify new devices: ask each new device once who it is (reverse DNS, NetBIOS, mDNS, UPnP, SNMP,\n"
            "# SMB hello). Set in the web interface (Devices). See sense/wsaidentify.py.\n"
            f"enabled={'yes' if body.enabled else 'no'}\n")
    d = os.path.dirname(os.path.abspath(IDENTIFY_CONF))
    try:
        fd, tmp = tempfile.mkstemp(prefix=".identify-", dir=d)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, IDENTIFY_CONF)
    except OSError as e:
        raise HTTPException(500, f"Cannot write the settings in {d}: {e.strerror}.")
    _audit(user, what="identify-devices", enabled=body.enabled)
    return {"enabled": body.enabled}


@router.post("/{addr}/identify")
def identify_again(addr: str, user: str = Depends(current_user)):
    ip = _ip(addr)
    mac = Ident().mac_of.get(ip)
    if not mac:
        raise HTTPException(404, "The device detector has not seen this device's hardware address yet, so it cannot be "
                                 "identified. It usually appears within a few minutes of the device being active.")
    now = int(time.time())
    try:
        with open(IDENTIFY_AGAIN) as f:
            lines = f.read().splitlines()[-199:]
    except OSError:
        lines = []
    lines.append(f"{mac} {now}")
    try:
        with open(IDENTIFY_AGAIN + ".tmp", "w") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(IDENTIFY_AGAIN + ".tmp", 0o644)
        os.replace(IDENTIFY_AGAIN + ".tmp", IDENTIFY_AGAIN)
    except OSError as e:
        raise HTTPException(500, f"Cannot save the request: {e.strerror}.")
    _audit(user, what="identify-again", device=ip, mac=mac)
    return {"mac": mac, "asked": now}


@router.get("/names")
def get_names(user: str = Depends(current_user)):
    admin, auto = Ident().name_maps()
    return {"names": admin, "auto": auto}


@router.put("/{addr}")
def set_name(addr: str, body: Name, user: str = Depends(current_user)):
    ip = _ip(addr)
    name = " ".join(body.name.split())
    if any(ord(c) < 32 for c in name):
        raise HTTPException(422, "The name has characters that are not allowed.")
    with _LOCK:
        ident = Ident()
        mac = ident.mac_of.get(ip)
        names = ident.saved
        old = ident.admin_name(ip)
        names.pop(ip, None)
        if mac:
            names.pop(mac, None)
        if name:
            names[mac or ip] = name
        _save_names(names)
    if mac and old != (name or None):
        from . import sync
        sync.on_device_names_change(user)
    if old != (name or None):
        try:
            with open(ADMIN_LOG, "a") as f:
                f.write(json.dumps({"t": int(time.time()), "user": user, "what": "device-name", "device": ip,
                                    "mac": mac, "from": old, "to": name or None}) + "\n")
        except OSError:
            pass
    return {"ip": ip, "mac": mac, "name": name or None}


class Iot(BaseModel):
    on: bool


@router.put("/{addr}/iot")
def set_iot(addr: str, body: Iot, user: str = Depends(admin_user)):
    """Mark a device as IoT (by its MAC address, so it stays marked when its address changes): it goes to the IoT
    policy group (made the first time): no content filtering, never asked to sign in, security categories still
    blocked, everything logged."""
    ip = _ip(addr)
    ident = Ident()
    mac = ident.mac_of.get(ip)
    if not mac:
        raise HTTPException(422, "The box does not know this device's network card (MAC address) yet, so it cannot follow "
                                 "it when its address changes. It must be on the inside of the box and have been seen lately.")
    with _LOCK:
        d = load_iot()
        was = mac in d
        if body.on:
            d[mac] = {"t": int(time.time()), "user": user}
        else:
            d.pop(mac, None)
        _save_iot(d)
    group = None
    if body.on:
        from . import policy
        group = policy.ensure_iot_group(user)
    from . import users as us
    us.write_assign()
    if was != body.on:
        try:
            with open(ADMIN_LOG, "a") as f:
                f.write(json.dumps({"t": int(time.time()), "user": user, "what": "device-iot", "device": ip, "mac": mac,
                                    "on": body.on}) + "\n")
        except OSError:
            pass
    return {"ip": ip, "mac": mac, "iot": body.on, "group": group}


class Role(BaseModel):
    role: str   # "normal", "iot" or "server"


def _held(ident) -> dict:
    from . import quarantine
    return quarantine.held(ident)


def _wait_group() -> str:
    from . import quarantine
    return quarantine.load()["group"]


def role_of(ip: str, mac: str | None, iot: dict, srv) -> str:
    return "iot" if mac and mac in iot else "server" if srv(ip) else "normal"


@router.put("/{addr}/role")
def set_role(addr: str, body: Role, user: str = Depends(admin_user)):
    """What a device is, the same from the Devices page and the Users page: Normal, IoT (its own policy group: no content
    filtering, never asked to sign in) or Server (many people sign in through it: none of them becomes the person there).
    One at a time."""
    if body.role not in ("normal", "iot", "server"):
        raise HTTPException(422, "What it is: normal, iot or server.")
    ip = _ip(addr)
    mac = Ident().mac_of.get(ip)
    if mac:   # saying what it is lets a waiting new device in
        from . import quarantine
        quarantine.approve(mac, user)
    if body.role == "iot" or (mac and mac in load_iot()):
        set_iot(addr, Iot(on=body.role == "iot"), user)
    srv = users.server_matcher()
    if (body.role == "server") != srv(ip):
        users.set_device_server(ip, mac, body.role == "server", user)
        if body.role != "server" and users.server_matcher()(ip):
            raise HTTPException(409, "It is still a server through a subnet or name on the Servers list (Logged-on users page).")
    return {"ip": ip, "mac": mac, "role": body.role}


# ---- devices seen ----
def device_list(events: list[Event], since: int, ident: Ident) -> list[dict]:
    devs: dict[str, dict] = {}
    for e in events:
        if e.t < since:
            continue
        d = devs.get(e.client)
        if d is None:
            d = devs[e.client] = {"ip": e.client, "first": e.t, "last": e.t, "lookups": 0, "blocks": 0,
                                  "bytes": 0, "group": None, "sites": set()}
        d["last"] = max(d["last"], e.t)
        if e.group:
            d["group"] = e.group
        if e.kind == "dns":
            d["lookups"] += 1
            d["sites"].add(site_of(e.site))
        if e.action in BLOCKED:
            d["blocks"] += 1
        if e.kind == "end":
            d["bytes"] += e.bytes_up + e.bytes_down
    admin, _ = ident.name_maps()
    for ip in admin:
        if ip not in devs:
            devs[ip] = {"ip": ip, "first": None, "last": None, "lookups": 0, "blocks": 0, "bytes": 0,
                        "group": None, "sites": set()}
    # devices the detector remembers (kept for good), also when they have not been active lately
    for ip, mac in ident.mac_of.items():
        if ip not in devs:
            devs[ip] = {"ip": ip, "first": None, "last": None, "lookups": 0, "blocks": 0, "bytes": 0,
                        "group": None, "sites": set()}
    out = []
    gw, mine, identify, roles, iot = gateways(), own_macs(), identify_enabled(), port_roles(), load_iot()
    srv = users.server_matcher()
    from . import quarantine
    waiting = quarantine.held(ident)
    cas = agentident.ca_state()
    for d in devs.values():
        d["sites"] = len(d["sites"])
        d["waiting"] = d["ip"] in waiting
        d["name"] = ident.admin_name(d["ip"])
        d["auto_name"] = ident.auto_name(d["ip"])
        d["pc_name"] = (ident.computers().get(d["ip"]) or [None])[0]  # (the name policy groups may match on)
        d["user"] = ident.user(d["ip"])
        rec = ident.record(d["ip"]) or {}
        d.update({"mac": rec.get("mac"), "maker": rec.get("maker"), "kind": rec.get("kind"), "os": rec.get("os"),
                  "side": side_of(rec, roles) if rec else None, "gateway": d["ip"] in gw})
        d["last"] = max(d["last"] or 0, rec.get("last") or 0) or None
        d["this_box"] = bool(d["mac"] and d["mac"].lower() in mine)
        d["iot"] = bool(d["mac"] and d["mac"] in iot)
        d["role"] = role_of(d["ip"], d["mac"], iot, srv)
        d["iot_hint"] = None if d["iot"] or d["this_box"] or d["gateway"] else iot_hint(rec)
        if not d["name"] and not d["auto_name"]:
            d["unnamed_why"] = unnamed_why(d, rec, gw, mine, identify)
        d["first_seen"] = rec.get("first") or d["first"]
        d["ca"] = (cas.get(d["ip"]) or {}).get("result")   # the agent's check of the inspection CA
        out.append(d)
    out.sort(key=lambda d: -(d["last"] or 0))
    return out


@router.get("")
def get_devices(hours: int = Query(24 * 7, ge=1, le=24 * 31), within: int = Query(0, ge=0, le=3650),
                away: int = Query(0, ge=0, le=3650), ca: str = Query("", pattern="^(|missing|yes|old)$"),
                user: str = Depends(current_user)):
    """Activity totals cover the last `hours`. Show: seen within `within` days, or not seen for `away` days
    (both 0: everything known)."""
    now = int(time.time())
    out = device_list(STORE.snapshot(), now - hours * 3600, Ident())
    if within:
        out = [d for d in out if d["last"] and d["last"] >= now - within * 86400]
    if away:
        out = [d for d in out if not d["last"] or d["last"] < now - away * 86400]
    if isinstance(ca, str) and ca:   # (called from Python, e.g. the Assistant: the Query default) the agent's check of the inspection CA: missing (not installed, or the chain incomplete), yes, old
        out = [d for d in out if d["ca"] in (("no", "incomplete") if ca == "missing" else (ca,))]
    return out


# ---- clues from what a device looks up (operating systems check these when they join a network) ----
CLUES = (
    ("msftconnecttest.com", "Windows"), ("msftncsi.com", "Windows"), ("windowsupdate.com", "Windows"),
    ("captive.apple.com", "Apple (iPhone, iPad or Mac)"), ("swscan.apple.com", "macOS"),
    ("mesu.apple.com", "Apple (iPhone, iPad or Mac)"),
    ("connectivitycheck.gstatic.com", "Android or ChromeOS"), ("connectivitycheck.android.com", "Android"),
    ("play.googleapis.com", "Android"), ("clients3.google.com", "Android or ChromeOS"),
    ("connectivity-check.ubuntu.com", "Ubuntu Linux"), ("nmcheck.gnome.org", "Linux (GNOME)"),
    ("networkcheck.kde.org", "Linux (KDE)"), ("detectportal.firefox.com", "Firefox browser"),
    ("xboxlive.com", "Xbox"), ("playstation.net", "PlayStation"), ("roku.com", "Roku"),
    ("device-metrics-us.amazon.com", "Amazon device (Echo, Fire TV or Kindle)"),
    ("samsungcloudsolution.com", "Samsung device"), ("lgtvsdp.com", "LG TV"),
)


def clues(events: list[Event]) -> list[dict]:
    found: dict[str, dict] = {}
    for e in events:
        if e.kind != "dns":
            continue
        name = e.site.lower()
        for dom, what in CLUES:
            if name == dom or name.endswith("." + dom):
                c = found.setdefault(what, {"what": what, "seen": name, "count": 0})
                c["count"] += 1
                break
    return sorted(found.values(), key=lambda c: -c["count"])


# ---- one device ----
def timeline(events: list[Event], limit: int = 400, offset: int = 0, until: int = 0, count: list | None = None) -> list[dict]:
    """Visits, newest first. A connection's usage line arrives when it ends, so its span (start = end - secs)
    can reach back over earlier activity: spans are merged per site after sorting by start. Pages: `offset`
    visits skipped among those started by `until` (when the first page was seen, so new visits don't shift them)."""
    by_site: dict[str, list[tuple[int, Event]]] = {}
    for e in events:
        start = e.t - e.secs if e.kind == "end" else e.t
        by_site.setdefault(site_of(e.site), []).append((start, e))
    visits: list[dict] = []
    for key, items in by_site.items():
        items.sort(key=lambda x: x[0])
        v = None
        for start, e in items:
            if v is None or start - v["end"] > VISIT_GAP:
                v = {"site": key, "start": start, "end": e.t, "hosts": Counter(), "lookups": 0, "connections": 0,
                     "bytes": 0, "blocked": 0, "category": None, "actions": set(), "searches": []}
                visits.append(v)
            v["end"] = max(v["end"], e.t)
            v["hosts"][e.site] += 1
            v["actions"].add(e.action)
            if e.search and e.search not in v["searches"]:
                v["searches"].append(e.search)
            if e.kind == "dns":
                v["lookups"] += 1
            elif e.kind == "conn":
                v["connections"] += 1
            else:
                v["bytes"] += e.bytes_up + e.bytes_down
            if e.action in BLOCKED:
                v["blocked"] += 1
                v["category"] = e.category or v["category"]
                # what it really was: stopped, warned, or only logged (Audit only: the page still opened)
                rank = {"audit": 0, "warn": 1, "block": 2}
                if rank.get(e.action, 0) >= rank.get(v.get("stop") or "audit", 0):
                    v["stop"] = e.action
    visits.sort(key=lambda v: v["start"], reverse=True)
    if until:
        visits = [v for v in visits if v["start"] <= until]
    if count is not None:
        count.append(len(visits))
    out = []
    for v in visits[offset:offset + limit]:
        v["hosts"] = [h for h, _ in v["hosts"].most_common(4)]
        v["actions"] = sorted(v["actions"])
        v["searches"] = [{"search": t, "concern": searches.label(searches.concern(t)) or None}
                         for t in v["searches"][-20:]]
        out.append(v)
    return out


def _clues(ip: str, mine: list[Event], lookups: int) -> dict:
    """A DNS server's lookups (a domain controller's, say) are made for the devices that use it: their clues are not
    about the server itself, so it gets none, and says why."""
    from .dnsvia import relays_for_others
    why = relays_for_others(ip, lookups, sum(1 for e in mine if e.kind == "conn"))
    return {"clues": [], "dns_for_others": why} if why else {"clues": clues(mine), "dns_for_others": None}


TL_PAGE = 100  # timeline visits a page


def device_detail(events: list[Event], ip: str, since: int, hours: int, ident: Ident, tl_page: int = 0,
                  tl_until: int = 0) -> dict:
    mine = [e for e in events if e.client == ip and e.t >= since]
    span = 3600 if hours <= 48 else 6 * 3600 if hours <= 24 * 8 else 24 * 3600
    now = int(time.time())
    first_bucket = (since // span) * span
    n = (now - first_bucket) // span + 1
    buckets = [{"t": first_bucket + i * span, "lookups": 0, "blocks": 0} for i in range(n)]
    lookups = blocks = up = down = 0
    sites: set[str] = set()
    data_site: Counter = Counter()
    blocked_site: Counter = Counter()
    blocked_cat: Counter = Counter()
    group = None
    for e in mine:
        group = e.group or group
        b = buckets[min(n - 1, max(0, (e.t - first_bucket) // span))]
        if e.kind == "dns":
            lookups += 1
            b["lookups"] += 1
            sites.add(site_of(e.site))
        if e.action in BLOCKED:
            blocks += 1
            b["blocks"] += 1
            blocked_site[e.site] += 1
            blocked_cat[e.category or "other"] += 1
        if e.kind == "end":
            up += e.bytes_up
            down += e.bytes_down
            data_site[site_of(e.site)] += e.bytes_up + e.bytes_down
    return {
        "ip": ip, "iot": bool(ident.mac_of.get(ip) in load_iot()), "waiting": _held(ident).get(ip) and _wait_group(),
        "role": role_of(ip, ident.mac_of.get(ip), load_iot(), users.server_matcher()),
        "iot_hint": iot_hint(ident.record(ip) or {}) if ident.record(ip) else None,
        "name": ident.admin_name(ip), "auto_name": ident.auto_name(ip), "about": ({**ident.record(ip), "side": side_of(ident.record(ip))} if ident.record(ip) else None),
        "user": ident.user(ip), "user_logon": users.bindings().get(ip), "domain_pc": users.computer_at(ip),
        "scanner": scanners.for_ip(ip, ident), "cert_rejects": certreject.for_device(ip),
        "agent_ident": agentident.at(ip, None, ident.mac_of.get(ip), users._tunnel(ip, time.time())),
        "agent_ca": agentident.ca_state().get(ip),
        "domain_use": users.domain_name_use(ip, users.computer_at(ip), ident, {ip: 1} if ident.admin_name(ip) else {},
                                            int(time.time())) if users.computer_at(ip) else None,
        **_clues(ip, mine, lookups), **_group_now(ip, group), "since": since, "bucket_secs": span,
        "first": mine[0].t if mine else None, "last": max(mine[-1].t if mine else 0, int((ident.record(ip) or {}).get("last") or 0)) or None,
        "lookups": lookups, "blocks": blocks, "bytes_up": up, "bytes_down": down, "sites": len(sites),
        "hours": buckets, "data_sites": data_site.most_common(8), "blocked_sites": blocked_site.most_common(8),
        "blocked_categories": blocked_cat.most_common(8), **_timeline_page(mine, tl_page, tl_until),
        "searches": searches.recent(searches.merged(mine, since, ip), since, limit=100),
    }


def _group_now(ip: str, last: str | None) -> dict:
    """The policy group the filter puts this address in now ("group"; the one on its last logged request when the
    filter is not answering, "group_live" false) and where it comes from ("group_from": users.why_assigned)."""
    from .explain import _socket
    try:
        d = _socket(f"explain {ip} wsa-rules.invalid")
    except HTTPException:
        d = {}
    live = "group" in d
    out = {"group": d.get("group") if live else last, "group_live": live, "group_last": last}
    try:
        w = users.why_assigned(ip)
        out["group_from"] = {**w["source"], "how": d.get("how"), "iot": bool(w.get("iot")), "waiting": bool(w.get("waiting")),
                             "name_match": next((g["name_match"] for g in w["groups"] if g["chosen"]), None),
                             "ad_match": next((g["ad_match"] for g in w["groups"] if g["chosen"]), None)}
    except Exception as e:   # noqa: BLE001 - the page still shows the rest
        print(f"device page: group from: {e!r}", flush=True)
    return out


def _timeline_page(mine: list[Event], page: int, until: int) -> dict:
    n: list[int] = []
    tl = timeline(mine, TL_PAGE + 1, page * TL_PAGE, until if page else 0, n)
    return {"timeline": tl[:TL_PAGE], "timeline_more": len(tl) > TL_PAGE, "timeline_page": page,
            "timeline_pages": max(1, -(-n[0] // TL_PAGE))}


@router.get("/{addr}")
def get_device(addr: str, hours: int = Query(24, ge=1, le=24 * 31), tl_page: int = Query(0, ge=0, le=10_000),
               tl_until: int = Query(0, ge=0), user: str = Depends(current_user)):
    ip = _ip(addr)
    return device_detail(STORE.snapshot(), ip, int(time.time()) - hours * 3600, hours, Ident(), tl_page, tl_until)
