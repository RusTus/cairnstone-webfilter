"""Users: who is signed in at each device, from the domain controllers' logon events.

A small PowerShell script on each domain controller (logon_reporter.ps1, downloaded from the Users page with
this box's address, a token and the box's certificate fingerprint filled in) reads the DC's own Security log
(4624 logon, 4768 Kerberos ticket) and POSTs "user X signed in at address Y" to /api/logons. Nothing is
installed on the PCs and no domain password is stored on the box.

The newest logon at an address wins; a binding older than USER_TTL is shown as earlier, not current.
"""
import fnmatch
import ipaddress
import json
import os
import re
import secrets
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, current_user

USERS_FILE = os.path.join(STATE_DIR, "users.json")
CERT = os.environ.get("WSA_WEB_CERT", "/etc/wsa/web.pem")
SCRIPT = os.path.join(os.path.dirname(__file__), "logon_reporter.ps1")
# address -> policy group, for devices whose signed-in user is in a group's AD groups (read by the filter)
ASSIGN_FILE = os.environ.get("WSA_ASSIGN_FILE", os.path.join(STATE_DIR, "assign.json"))
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
USER_TTL = 12 * 3600
# accounts that are never a person at a device (computer accounts, Windows' own): dropped
# (computer accounts, NAME$, give the computer's name at its address instead: see `computer_names`)
SKIP = re.compile(r"^(anonymous logon|system|local service|network service|dwm-\d+|umfd-\d+|.*\$|krbtgt)$", re.I)
NAME_HISTORY = 5  # earlier computer names kept per address
GROUP_FRESH = 24 * 3600  # a computer's name in the domain counts for policy groups this long after its sign-in
PC_TTL = 30 * 24 * 3600  # a computer's name is kept at its address this long after its last sign-in
# service accounts that are always known as such: Azure AD Connect's MSOL_... / AAD_..., Exchange's HealthMailbox...
AUTO_SERVICE = re.compile(r"^(msol_[0-9a-f]+|aad_[0-9a-f]+|healthmailbox[0-9a-f]*)$", re.I)
SERVICE_KEEP = 5  # service accounts remembered per address
SHARED_KEEP = 8  # people remembered per server (the Servers list)
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
SERVER_ENTRY = re.compile(r"^[A-Za-z0-9*?._:/-]{1,128}$")


def ignored(user: str, patterns) -> bool:
    """A service account (the Users page list, stored as "ignore")? Entries may use * and ? (svc-*), any case.
    Service accounts never take a device over from the person signed in there; they are shown beside them."""
    u = user.lower()
    return bool(AUTO_SERVICE.match(u)) or any(fnmatch.fnmatchcase(u, p.lower()) for p in patterns)


def _note_service(d: dict, ip: str, s: dict) -> None:
    """Remember a service account seen at an address (newest per account, a few per address)."""
    lst = [x for x in d["service"].get(ip, []) if x["user"].lower() != s["user"].lower()
           or x["t"] > s["t"]]
    if not any(x["user"].lower() == s["user"].lower() for x in lst):
        lst.append(s)
    d["service"][ip] = sorted(lst, key=lambda x: -x["t"])[:SERVICE_KEEP]


# ---- servers: addresses where many people sign in through the machine (Exchange, remote desktop, a firewall's VPN
# check). Their sign-ins are listed there, but nobody is "the" person at a server: it never takes their policy. ----
def _note_shared(d: dict, ip: str, s: dict) -> None:
    lst = [x for x in d["shared"].get(ip, []) if x["user"].lower() != s["user"].lower() or x["t"] > s["t"]]
    if not any(x["user"].lower() == s["user"].lower() for x in lst):
        lst.append(s)
    d["shared"][ip] = sorted(lst, key=lambda x: -x["t"])[:SHARED_KEEP]


def server_matcher(entries: list[str] | None = None):
    """A function address -> is it on the Servers list (an address, a subnet, or a device name with * and ?)."""
    if entries is None:
        with _LOCK:
            entries = list(_load()["servers"])
    nets, pats, macs = [], [], set()
    for x in entries:
        if MAC.match(x.lower()):   # a device's network card ("What it is: Server" on Devices or Users)
            macs.add(x.lower())
            continue
        try:
            nets.append(ipaddress.ip_network(x, strict=False))
        except ValueError:
            pats.append(x.lower())
    names: dict[str, set[str]] = {}
    mac_of: dict[str, str] = {}
    if pats or macs:
        from .devices import Ident  # (devices imports this module)
        ident = Ident()
        mac_of = ident.mac_of
        if pats:
            names = device_names(ident)

    def match(ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if any(a.version == n.version and a in n for n in nets) or mac_of.get(ip) in macs:
            return True
        return any(fnmatch.fnmatchcase(n, p) for p in pats for n in names.get(ip, ()))
    return match


def _move_to_servers(d: dict, srv) -> bool:
    """Sign-ins kept as "the person" at an address that is (now) a server: listed at the server instead."""
    moved = False
    for ip in [ip for ip in d["bindings"] if srv(ip)]:
        b = d["bindings"].pop(ip)
        for x in (b.get("before"), b):
            if x:
                _note_shared(d, ip, {"user": x["user"], "domain": x.get("domain", ""), "t": x["t"], "dc": b.get("dc")})
        moved = True
    return moved

router = APIRouter(prefix="/api/users")
logons = APIRouter()
_LOCK = threading.Lock()
_ASSIGN_LOCK = threading.Lock()
ASSIGN_EVERY = float(os.environ.get("WSA_ASSIGN_EVERY", "30"))
_state: dict = {}


def _load() -> dict:
    if _state:
        return _state
    try:
        with open(USERS_FILE) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    d.setdefault("bindings", {})
    d.setdefault("dcs", {})
    d.setdefault("ignore", [])
    d.setdefault("service", {})
    d.setdefault("servers", [])  # the Servers list: addresses, subnets or device names
    d.setdefault("shared", {})  # server address -> people who signed in through it [{user, domain, t, dc}]
    d.setdefault("computers", {})  # address -> {name, t, dc}: the computer account that signed in from there  # address -> service accounts seen there [{user, domain, t, dc}]
    if not isinstance(d.get("token"), str) or len(d["token"]) < 20:
        d["token"] = secrets.token_urlsafe(32)
    _state.update(d)
    return _state


def _save() -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".users-")
    with os.fdopen(fd, "w") as f:  # 0600: holds the token
        json.dump(_state, f, indent=0)
    os.replace(tmp, USERS_FILE)


def bindings() -> dict[str, dict]:
    """address -> {user, domain, t, how, dc} (newest logon)."""
    with _LOCK:
        return dict(_load()["bindings"])


def snapshot() -> tuple[dict, dict, dict]:
    """(address -> binding, address -> service accounts seen there (and, at a server, the people who signed in
    through it, marked server), domain controller address -> name), copies."""
    with _LOCK:
        d = _load()
        service = {ip: list(v) for ip, v in d["service"].items()}
        for ip, lst in d["shared"].items():
            service[ip] = [{**x, "server": True} for x in lst] + service.get(ip, [])
        return dict(d["bindings"]), service, _dc_addrs(d)


LATE_LAG = 600          # sign-ins arriving more than 10 minutes after they happened
QUIET = 4 * 3600        # no sign-ins for 4 hours while another domain controller had some in the last hour


def dc_state(v: dict, dcs: dict, now: int) -> dict:
    """{"late": why or None} for a domain controller that reports (Connected) but whose sign-ins are late or missing,
    so PCs would soon lose their person (Users page badge, summary email)."""
    if now - v.get("last", 0) >= 180:
        return {"late": None}
    if v.get("ahead"):
        return {"late": "Its clock is ahead of this box's: sign-ins dated in the future are skipped. Check the time on both."}
    if v.get("lag", 0) > LATE_LAG and now - v.get("on_time", 0) > 1800:   # (one batch of old ones is not late)
        return {"late": f"Sign-ins arrive {v['lag'] // 60} minutes after they happen (busy, or its clock is behind)."}
    others = [x for x in dcs.values() if x is not v and now - x.get("last_event", 0) < 3600]
    since = v.get("last_event") or v.get("first", now)
    if others and now - since > QUIET:
        return {"late": f"No sign-ins for {(now - since) // 3600} hours while other domain controllers have them: "
                        "is its audit policy (logon events) still on?"}
    return {"late": None}


def dc_problems(now: int | None = None) -> list[str]:
    """Domain controllers not reporting or late, one line each (summary email)."""
    now = now or int(time.time())
    with _LOCK:
        dcs = json.loads(json.dumps(_load()["dcs"]))
    out = []
    for k, v in sorted(dcs.items()):
        if now - v.get("last", 0) >= 180:
            out.append(f"Domain controller {k} is not reporting sign-ins (Users page).")
        elif (why := dc_state(v, dcs, now)["late"]):
            out.append(f"Domain controller {k} is late: {why}")
    return out


def computer_names(now: int | None = None) -> dict[str, tuple[str, int]]:
    """Address -> (the computer's name in the domain, when it last signed in): the newest computer sign-in
    there, within PC_TTL. A renamed computer signs in under its new name, which then replaces the old one."""
    now = now or int(time.time())
    with _LOCK:
        return {ip: (c["name"], c["t"]) for ip, c in _load()["computers"].items() if now - c["t"] <= PC_TTL}


def _macs_now() -> dict[str, str]:
    """Address -> the network card heard there last (the device detector), {} without it."""
    return {ip: m for ip, (m, _) in _macs_seen().items()}


MAC_NEAR = 600   # a network card is noted on a sign-in only if it was heard at the address this close to it
NO_CARRY_KINDS = ("Phone", "Phone or tablet", "Tablet", "Watch")


def _macs_seen() -> dict[str, tuple[str, int]]:
    """Address -> (the network card heard there last, when), {} without the device detector."""
    try:
        from .devices import sense_devices   # (devices imports this module)
        out: dict[str, tuple[str, int]] = {}
        for mac, rec in sense_devices().items():
            for ip, t in (rec.get("ips") or {}).items():
                if t >= out.get(ip, ("", -1))[1]:
                    out[ip] = (mac, int(t))
        return out
    except Exception:   # noqa: BLE001 - the sign-in is kept all the same
        return {}


def _card_at(macs: dict, ip: str, t: int) -> str | None:
    """The network card at an address at a sign-in: only one heard there within MAC_NEAR of it. A card heard there
    long before (a phone that had the address earlier) is not the signing-in device's."""
    m = macs.get(ip)
    return m[0] if m and m[1] >= t - MAC_NEAR else None


def no_carry(mac: str, ident) -> bool:
    """A network card a name or person is never carried on to another address with: a private (locally
    administered) MAC, which phones and Wi-Fi laptops make up and change, or a phone, tablet or watch."""
    try:
        if int(mac.split(":")[0], 16) & 2:
            return True
    except ValueError:
        pass
    return ((ident.sense.get(mac) or {}).get("kind") or "") in NO_CARRY_KINDS


def computer_at(ip: str) -> dict | None:
    """The domain's record for an address: {name, t, dc, first, earlier: [{name, first, last}]} (newest first)."""
    with _LOCK:
        c = _load()["computers"].get(ip)
        return json.loads(json.dumps(c)) if c else None


def _dc_addrs(d: dict) -> dict[str, str]:
    """The domain controllers' own addresses (where their reports come from) -> name."""
    return {v["address"]: k for k, v in d["dcs"].items() if v.get("address")}


SERVICE_NEAR = 15 * 60  # a service account counts as part of an event when it signed in this long before it


def who_at(ip: str, t: int, binds: dict, service: dict, dcs: dict | None = None) -> dict:
    """Who was signed in at an address at time t: {user, domain, dc} (the newest logon there at or before t, or
    the one before it) and the service accounts that signed in there shortly before ({also: [...]}); {} when
    nobody is known. A domain controller's own address is {dc_self: its name}: nobody sits there, and its DNS
    lookups are made for other devices."""
    if dcs and ip in dcs:
        return {"dc_self": dcs[ip]}
    from . import vpnusers
    if vpnusers.is_vpn(ip):   # a VPN tunnel address: the person who had the tunnel then (not whoever had it last)
        u = vpnusers.user_at(ip, t)
        return {"user": u, "domain": "", "vpn": True} if u else {"vpn": True}
    svc = service.get(ip, [])
    if svc and svc[0].get("server"):  # a server: whoever signed in through it lately, nobody in particular
        near = [{"user": x["user"], "dc": x.get("dc")} for x in svc if -60 <= t - x["t"] <= SERVICE_NEAR]
        # (named at_server: Activity's events have their own "server", the address the device talked to)
        return {"at_server": True, **({"also": near} if near else {})}
    out: dict = {}
    b = binds.get(ip)
    for c in (b, (b or {}).get("before")):
        if c and c["t"] <= t + 60 and t - c["t"] <= USER_TTL and (not c.get("until") or t < c["until"]):
            out = {"user": c["user"], "domain": c.get("domain", ""), "dc": c.get("dc") or (b or {}).get("dc")}
            break
    also = [{"user": x["user"], "dc": x.get("dc")} for x in service.get(ip, []) if -60 <= t - x["t"] <= SERVICE_NEAR]
    if also:
        out["also"] = also
    return out


def _policy_groups() -> list[dict]:
    """Policy groups chosen by who (AD groups) or what (device names), in file order:
    {name, ad: lower-cased AD groups, dev: lower-cased name patterns, nets: where it applies (empty: anywhere)}."""
    import tomllib
    from .policy import FILTER
    try:
        with open(FILTER, "rb") as f:
            cfg = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError):
        return []
    out = []
    for g in cfg.get("group", []):
        if not g.get("ad_groups") and not g.get("device_names"):
            continue
        nets = []
        for n in g.get("subnets", []):
            try:
                nets.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                pass
        # no addresses: anywhere; 0.0.0.0/0 or ::/0: anywhere for that address family
        anywhere = {n.version for n in nets if n.prefixlen == 0} if nets else {4, 6}
        nets = [n for n in nets if n.prefixlen]
        out.append({"name": g["name"], "ad": {x.lower() for x in g.get("ad_groups", [])},
                    "dev": [x.lower() for x in g.get("device_names", [])], "nets": nets, "anywhere": anywhere})
    return out


def _within(ip: str, g: dict) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version in g["anywhere"] or any(a in n for n in g["nets"] if n.version == a.version)


def domain_name_use(ip: str, c: dict | None, ident, admin: dict, now: int) -> str:
    """Whether the domain's name for an address counts for policy groups: "yes", or why not - "saved" (an admin
    named the device: that name is the one), "old" (no sign-in there for GROUP_FRESH: the address may have gone to
    another device) or "other" (a different network card is at the address now than at the sign-in)."""
    if ip in admin:
        return "saved"
    if not c or now - int(c["t"]) > GROUP_FRESH:
        return "old"
    cur = ident.mac_of.get(ip)
    if cur and c.get("mac") and c["mac"] != cur:
        return "other"
    if cur and not c.get("mac"):   # (a sign-in noted before network cards were): a device first heard after it
        first = int((ident.sense.get(cur) or {}).get("first") or 0)
        if first > int(c["t"]):
            return "other"
    return "yes"


def _tunnel(ip: str, now: float):
    """A VPN tunnel address with tunnel events (FortiGate syslog): (start, user) of the tunnel there now, or False
    when none is up there; None when there are no tunnel events for it (the time rules alone then)."""
    from . import vpnusers
    if not vpnusers.is_vpn(ip):
        return None
    rows = vpnusers._index().get(ip)
    if not rows:
        return None
    for row in reversed(rows):
        if row[0] - 5 <= now <= vpnusers._end_of(row) + 60:
            return row[0], row[2]
        if row[0] < now - vpnusers.OPEN_MAX:
            break
    return False


def _by_mac(recs: dict) -> dict[str, tuple[str, dict]]:
    """Network card -> (address, record): the newest record noted with that card (a sign-in, a logon)."""
    out: dict[str, tuple[str, dict]] = {}
    for ip, r in recs.items():
        m = r.get("mac")
        if m and (m not in out or r["t"] > out[m][1]["t"]):
            out[m] = (ip, r)
    return out


def pc_for(ip: str, ident, admin: dict, pcs: dict, bymac: dict, now: int) -> tuple[dict | None, str | None]:
    """The computer's name in the domain that counts for this address now, and how: "here" (signed in from this
    address, from the network card there now), "moved" (signed in from another address with the network card
    that is here now: a new DHCP address), "vpn" (signed in during the VPN tunnel there now); else None and why
    not ("saved", "old", "other", "vpn_ended") or None when nothing is known. The agent on the PC (agentident), while
    it is fresh, comes before the sign-ins: "agent"."""
    c = pcs.get(ip)
    use = domain_name_use(ip, c, ident, admin, now) if c else None
    if use == "saved":
        return None, "saved"
    tun = _tunnel(ip, now)
    from . import agentident
    a = agentident.at(ip, now, ident.mac_of.get(ip), tun)
    if a and a.get("computer"):
        return {"name": a["computer"].upper(), "t": int(a["t"]), "dc": "agent", "agent": True}, "agent"
    if tun is not None:   # a tunnel address: only a sign-in during the tunnel there now
        if c and use == "yes" and tun and int(c["t"]) >= tun[0] - 300:
            return c, "vpn"
        return None, ("vpn_ended" if c else None)
    best: tuple[dict | None, str | None] = (c, "here") if use == "yes" else (None, use)
    cur = ident.mac_of.get(ip)
    if cur and cur in bymac and not no_carry(cur, ident):
        oip, oc = bymac[cur]
        if oip != ip and now - int(oc["t"]) <= GROUP_FRESH and (best[0] is None or oc["t"] > best[0]["t"]):
            best = (oc, "moved")
    return best


def user_for(ip: str, ident, binds: dict, bymac: dict, now: int) -> tuple[dict | None, str | None]:
    """The person signed in that counts for this address now, and how: "here", "moved" (signed in with the
    network card that is here now, at another address), "vpn" (signed in during the VPN tunnel there now); else
    None and why not ("other": another network card is here now; "vpn_ended") or None. The agent on the PC
    (agentident), while it is fresh, comes first: "agent" (the one person signed in), or None and "agent_nobody"
    (nobody is); with several people signed in (a shared PC) the other sources decide."""
    b = binds.get(ip)
    ok = is_current(b, now)
    tun = _tunnel(ip, now)
    from . import agentident
    a = agentident.at(ip, now, ident.mac_of.get(ip), tun)
    if a is not None:
        if not a.get("users"):
            return None, "agent_nobody"
        if (ab := agentident.binding(a, ident.mac_of.get(ip))) is not None:
            return ab, "agent"
    if tun is not None:
        if ok and tun and (b.get("how") == "signin" or int(b["t"]) >= tun[0] - 300):
            return b, "vpn"
        return None, ("vpn_ended" if ok else None)
    why = None
    cur = ident.mac_of.get(ip)
    if ok and cur:
        if b.get("mac") and b["mac"] != cur:
            ok, why = False, "other"
        elif not b.get("mac"):   # (a logon noted before network cards were): a device first heard after it
            first = int((ident.sense.get(cur) or {}).get("first") or 0)
            if first > int(b["t"]):
                ok, why = False, "other"
    best: tuple[dict | None, str | None] = (b, "here") if ok else (None, why)
    if cur and cur in bymac and not no_carry(cur, ident):
        oip, ob = bymac[cur]
        if oip != ip and is_current(ob, now) and (best[0] is None or ob["t"] > best[0]["t"]):
            best = (ob, "moved")
    return best


def device_names(ident, now: int | None = None) -> dict[str, set[str]]:
    """address -> the device's names that its user cannot choose, lower-cased, for policy groups by device name. The
    name an admin gave it (Devices) when there is one - only that; else the computer's name in the domain while it
    is current (pc_for: signed in within GROUP_FRESH with the network card there now - at this address or, after
    a new DHCP address, another one - or during the VPN tunnel there now).
    Names a device announces itself (DHCP, NetBIOS, mDNS) are left out: anyone could rename a laptop "KIOSK-1" to
    get a kinder policy group."""
    now = now or int(time.time())
    out: dict[str, set[str]] = {}
    admin, _ = ident.name_maps()
    for ip, n in admin.items():
        out.setdefault(ip, set()).add(n.lower())
    with _LOCK:
        pcs = {ip: dict(c) for ip, c in _load()["computers"].items()}
    bymac = _by_mac(pcs)
    from . import agentident
    for ip in set(pcs) | set(ident.mac_of) | agentident.addresses():
        if ip in admin:
            continue
        c, _ = pc_for(ip, ident, admin, pcs, bymac, now)
        if c:
            out.setdefault(ip, set()).add(c["name"].lower())
    return out


def _iot_assign() -> dict[str, str]:
    from . import devices, policy
    try:
        name = policy.iot_group()
        return {ip: name for ip in devices.iot_ips()} if name else {}
    except Exception as e:   # never let it stop the other assignments
        print(f"assign: IoT: {e}", flush=True)
        return {}


def assignments(binds: dict, now: int | None = None, names: dict[str, set[str]] | None = None) -> dict[str, str]:
    """Address -> policy group: the first policy group (in order) whose AD groups include the signed-in user's, or
    whose device names match the device's - and whose addresses (if any) contain the device's address."""
    import fnmatch
    now = now or int(time.time())
    pg = _policy_groups()
    out = {}
    # devices marked as IoT (Devices page, by MAC) go to the IoT group, whoever is signed in and whatever they are called
    iot = _iot_assign()
    out.update(iot)
    # new devices waiting to be let in (Devices page, New devices wait) go to the waiting group
    try:
        from . import quarantine
        waiting = {ip: g for ip, g in quarantine.assign().items() if ip not in iot}
    except Exception as e:   # never let it stop the other assignments
        print(f"assign: waiting: {e}", flush=True)
        waiting = {}
    out.update(waiting)
    iot = {**iot, **waiting}
    if not pg:
        return out
    from .devices import Ident  # (devices imports this module)
    ident = Ident()
    if names is None and any(g["dev"] for g in pg):
        names = device_names(ident, now)
    names = names or {}
    # who is signed in follows the device (its network card), not the address: another card at the address drops
    # the person at once; the same card at a new address keeps them (user_for)
    bymac = _by_mac(binds)
    users = {}
    from . import agentident
    for ip in set(binds) | set(ident.mac_of) | agentident.addresses():
        b, _ = user_for(ip, ident, binds, bymac, now)
        if b:
            users[ip] = {x.lower() for x in b.get("groups") or []}
    for ip in set(users) | set(names):
        if ip in iot:
            continue
        mine, mynames = users.get(ip, set()), names.get(ip, set())
        for g in pg:
            if ((mine & g["ad"]) or any(fnmatch.fnmatchcase(n, p) for p in g["dev"] for n in mynames)) and _within(ip, g):
                out[ip] = g["name"]
                break
    return out


def why_assigned(ip: str, now: int | None = None) -> dict:
    """How `assignments` treats one address, for the "Why?" trail: who is signed in (and their AD groups), the
    device's names, and each group chosen by who - whether it matched, on what, and whether it applies here."""
    import fnmatch
    from .devices import Ident
    now = now or int(time.time())
    ident = Ident()
    with _LOCK:
        binds = {k: dict(v) for k, v in _load()["bindings"].items()}
        pcs = {k: dict(v) for k, v in _load()["computers"].items()}
    current, user_how = user_for(ip, ident, binds, _by_mac(binds), now)
    mine = {x.lower() for x in (current or {}).get("groups") or []}
    mynames = sorted(device_names(ident).get(ip, set()))
    pc = pcs.get(ip) or {}
    admin, _ = ident.name_maps()
    names_by = "saved" if ip in admin else "domain" if mynames else None
    domain_use = domain_name_use(ip, pc, ident, admin, now) if pc else None
    pcrec, pc_how = pc_for(ip, ident, admin, pcs, _by_mac(pcs), now)
    # where the group comes from, for the device page ("Group from: ...")
    source = {"user": user_at(current, now), "user_how": user_how, "user_t": (current or {}).get("t"),
              "user_dc": (current or {}).get("dc"), "pc": (pcrec or {}).get("name"), "pc_how": pc_how,
              "pc_t": (pcrec or {}).get("t"), "pc_dc": (pcrec or {}).get("dc"), "saved_name": admin.get(ip),
              "mac": ident.mac_of.get(ip)}
    groups, chosen = [], None
    for g in _policy_groups():
        ad = sorted(mine & g["ad"])
        name = next(([n, p] for p in g["dev"] for n in mynames if fnmatch.fnmatchcase(n, p)), None)
        within = _within(ip, g)
        hit = bool(ad or name) and within and chosen is None
        if hit:
            chosen = g["name"]
        groups.append({"group": g["name"], "ad_groups": sorted(g["ad"]), "device_names": g["dev"], "ad_match": ad,
                       "name_match": name, "within": within, "limited": bool(g["nets"]), "chosen": hit})
    iot = _iot_assign().get(ip)
    try:
        from . import quarantine
        waiting = None if iot else quarantine.assign().get(ip)
    except Exception:   # noqa: BLE001 - the trail still shows the rest
        waiting = None
    return {"user": user_at(current, now), "user_groups": sorted((current or {}).get("groups") or []),
            "names": mynames, "names_by": names_by, "domain_name": pc.get("name"), "domain_use": domain_use, "groups": groups, "chosen": iot or waiting or chosen, "iot": iot, "waiting": waiting,
            "source": source}


def write_assign() -> None:
    """Rewrite the filter's assignment file when it changes."""
    with _ASSIGN_LOCK:
        _write_assign()


def _write_assign() -> None:
    with _LOCK:
        binds = dict(_load()["bindings"])
    text = json.dumps(assignments(binds), sort_keys=True)
    try:
        with open(ASSIGN_FILE) as f:
            if f.read() == text:
                return
    except OSError:
        pass
    try:
        d = os.path.dirname(os.path.abspath(ASSIGN_FILE))
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".assign-")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, ASSIGN_FILE)
    except OSError:
        pass


def _assign_loop() -> None:
    while True:
        time.sleep(ASSIGN_EVERY)
        try:
            write_assign()  # device names and addresses change on their own: keep the filter's file current
        except Exception as e:  # never let one bad round stop it for good
            print(f"assign: {e}", flush=True)


def start() -> None:
    if ASSIGN_EVERY > 0:
        threading.Thread(target=_assign_loop, daemon=True, name="assign").start()


def is_current(b: dict | None, now: float | None = None) -> bool:
    """A binding still in force: a logon in the last USER_TTL; one from the sign-in page until its own end."""
    now = now or time.time()
    return bool(b) and now - b["t"] <= USER_TTL and (not b.get("until") or now < b["until"])


def user_at(b: dict | None, now: int | None = None) -> str | None:
    """'DOMAIN\\user' when the binding is current, else None."""
    if not is_current(b, now):
        return None
    return f"{b['domain']}\\{b['user']}" if b.get("domain") else b["user"]


def _audit(user: str, **what) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, **what}) + "\n")
    except OSError:
        pass


# ---- from the domain controllers ----
class Logon(BaseModel):
    t: int
    user: str = Field(max_length=128)
    domain: str = Field("", max_length=128)
    ip: str = Field(max_length=64)
    how: str = Field("", max_length=24)
    # the user's Active Directory groups (nested ones too), from newer reporter scripts
    groups: list[str] | None = Field(None, max_length=1000)


class Report(BaseModel):
    dc: str = Field(max_length=64)
    events: list[Logon] = Field(default_factory=list, max_length=1000)
    # Active Directory's Sites and Subnets {site: [subnets]}, from newer scripts about once an hour
    sites: dict[str, list[str]] | None = Field(None, max_length=200)


def ad_sites() -> dict:
    """{sites: {name: [subnets]}, t, dc} as a domain controller last sent it ({} before any)."""
    with _LOCK:
        return json.loads(json.dumps(_load().get("ad_sites") or {}))


def _clean_sites(raw: dict) -> dict[str, list[str]]:
    out = {}
    for name, nets in list(raw.items())[:200]:
        name = " ".join(str(name).split())[:64]
        if not name or any(c in name for c in '"\\'):
            continue
        ok = []
        for n in nets[:500]:
            try:
                ok.append(str(ipaddress.ip_network(str(n).strip(), strict=False)))
            except ValueError:
                pass
        out[name] = sorted(set(ok))
    return out


@logons.post("/api/logons")
def report(body: Report, request: Request):
    auth = request.headers.get("authorization", "")
    from . import sites
    sites_changed = False
    srv = server_matcher()  # (before the lock: device names read this module's state too)
    with _LOCK:
        d = _load()
        if not auth.startswith("Bearer ") or not secrets.compare_digest(auth[7:].encode(), d["token"].encode()):
            raise HTTPException(401, "Wrong token.")
        now = int(time.time())
        used = seen = pcs = 0
        macs = None
        dcs = {a.removeprefix("::ffff:") for a in _dc_addrs(d)}
        if request.client:
            dcs.add(request.client.host.removeprefix("::ffff:"))
        for ip in dcs:  # someone signed in at the domain controller itself (an admin): never a device's user
            d["bindings"].pop(ip, None)
            d["service"].pop(ip, None)
        for e in body.events:
            user = " ".join(e.user.split())
            pc = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]{0,62})\$", user)
            if not user or (SKIP.match(user) and not pc) or e.t > now + 300:
                continue
            try:
                ip = str(ipaddress.ip_address(e.ip.strip().removeprefix("::ffff:")))
            except ValueError:
                continue
            if ipaddress.ip_address(ip).is_loopback:
                continue
            if pc:  # (names at other sites too: their traffic passing through is listed by name)  # a computer signing in to the domain: its name at this address
                old = d["computers"].get(ip)
                name = pc.group(1).upper()
                if not old or old["t"] <= e.t:
                    new = {"name": name, "t": e.t, "dc": body.dc, "first": e.t, "earlier": []}
                    if macs is None:
                        macs = _macs_seen()
                    if card := _card_at(macs, ip, e.t):   # the card at the address then: a later device there is not this one
                        new["mac"] = card
                    if old:
                        new["earlier"] = old.get("earlier", [])
                        if old["name"] == name:
                            new["first"] = old.get("first", old["t"])
                        else:  # renamed, or another computer at this address: keep the old name in its history
                            new["earlier"] = ([{"name": old["name"], "first": old.get("first", old["t"]), "last": old["t"]}]
                                              + [x for x in new["earlier"] if x["name"] != name])[:NAME_HISTORY]
                    d["computers"][ip] = new
                pcs += 1
                continue
            if ip in dcs:  # (people at other sites are kept: their traffic passing through shows who it is)
                continue
            if ignored(user, d["ignore"]):  # shown beside the person, never in their place
                _note_service(d, ip, {"user": user, "domain": " ".join(e.domain.split()).upper(), "t": e.t,
                                      "dc": body.dc})
                seen += 1
                continue
            if srv(ip):  # a server: listed there, never "the" person at it
                _note_shared(d, ip, {"user": user, "domain": " ".join(e.domain.split()).upper(), "t": e.t, "dc": body.dc})
                d["bindings"].pop(ip, None)
                used += 1
                continue
            old = d["bindings"].get(ip)
            if old and old["t"] > e.t:
                continue
            new = {"user": user, "domain": " ".join(e.domain.split()).upper(), "t": e.t, "how": e.how, "dc": body.dc}
            if macs is None:
                macs = _macs_seen()
            if card := _card_at(macs, ip, e.t):   # the card at the address then: a later device there is not this person's
                new["mac"] = card
            if e.groups is not None:
                new["groups"] = sorted({" ".join(g.split())[:256] for g in e.groups if g.strip()}, key=str.lower)[:300]
            elif old and old["user"].lower() == user.lower() and old.get("groups"):
                new["groups"] = old["groups"]
            # (Kerberos events name the domain as CORP.EXAMPLE, logon events as CORP: compare the user only)
            if old and old["user"].lower() != user.lower():
                new["before"] = {k: old[k] for k in ("user", "domain", "t", "groups") if k in old}
            elif old and old.get("before"):
                new["before"] = old["before"]
            d["bindings"][ip] = new
            used += 1
        _move_to_servers(d, srv)  # (a name on the list learnt since)
        if len(d["shared"]) > 5000:
            d["shared"] = dict(sorted(d["shared"].items(), key=lambda kv: -kv[1][0]["t"])[:5000])
        if body.sites is not None:
            new_sites = _clean_sites(body.sites)
            old = d.get("ad_sites") or {}
            sites_changed = old.get("sites") != new_sites
            d["ad_sites"] = {"sites": new_sites, "t": now, "dc": body.dc}
        dc = d["dcs"].setdefault(body.dc, {"first": now, "events": 0})
        dc["last"] = now
        dc["events"] += used
        # how late its sign-ins arrive, and whether its clock is ahead (those are skipped above): see dc_state
        newest = max((e.t for e in body.events if e.t <= now + 300), default=None)
        if newest is not None:
            dc["lag"] = max(0, now - newest)
            dc["last_event"] = now
            if dc["lag"] <= LATE_LAG:
                dc["on_time"] = now
        dc["ahead"] = sum(e.t > now + 300 for e in body.events)
        dc["address"] = request.client.host.removeprefix("::ffff:") if request.client else None
        if len(d["bindings"]) > 20000:  # keep the newest
            d["bindings"] = dict(sorted(d["bindings"].items(), key=lambda kv: -kv[1]["t"])[:20000])
        if len(d["computers"]) > 20000:
            d["computers"] = dict(sorted(d["computers"].items(), key=lambda kv: -kv[1]["t"])[:20000])
        if len(d["service"]) > 20000:
            d["service"] = dict(sorted(d["service"].items(), key=lambda kv: -kv[1][0]["t"])[:20000])
        _save()
        missing = [ip for ip, b in d["bindings"].items() if "groups" not in b and int(time.time()) - b["t"] < 300]
    write_assign()
    if sites_changed:
        sites.apply_later()
    if missing:
        _fill_groups_later(missing)
    return {"ok": True, "used": used, "service": seen, "computers": pcs}


def bind_signin(ip: str, rec: dict) -> None:
    """The sign-in page: this person is at this address (until rec["until"]), like a logon from a domain controller."""
    with _LOCK:
        d = _load()
        old = d["bindings"].get(ip)
        new = {**rec, "how": "signin", "dc": "Sign-in page"}
        if old and old["user"].lower() != rec["user"].lower():
            new["before"] = {k: old[k] for k in ("user", "domain", "t", "groups") if k in old}
        d["bindings"][ip] = new
        _save()
    write_assign()


def unbind_signin(ip: str) -> bool:
    """Sign out (the sign-in page): only a binding the sign-in page made."""
    with _LOCK:
        d = _load()
        b = d["bindings"].get(ip)
        if not b or b.get("how") != "signin":
            return False
        b["until"] = int(time.time())
        _save()
    write_assign()
    return True


def _fill_groups_later(ips: list[str]) -> None:
    """Settings, Directory: look up the groups the domain controller script did not send (older scripts), in the
    background so the script's request is answered at once."""
    from . import directory
    d = directory.load()
    if not d["lookup_groups"] or not directory.configured(d):
        return

    def run():
        done = False
        for ip in ips[:200]:
            with _LOCK:
                b = _load()["bindings"].get(ip)
            if not b or "groups" in b:
                continue
            gs = directory.groups_for(b["user"])
            if gs is None:
                continue
            with _LOCK:
                d2 = _load()
                b2 = d2["bindings"].get(ip)
                if b2 and b2["user"].lower() == b["user"].lower() and "groups" not in b2:
                    b2["groups"], b2["groups_from"] = gs[:300], "directory"
                    _save()
                    done = True
        if done:
            write_assign()
    threading.Thread(target=run, daemon=True).start()


# ---- the Users page ----
@router.get("")
def get_users(user: str = Depends(current_user)):
    from .devices import Ident  # (devices imports this module)
    from . import sites
    ident = Ident()
    now = int(time.time())
    others, own = sites.nets()
    with _LOCK:
        d = _load()
        dca = _dc_addrs(d)
        rows = [{"ip": ip, **b, "current": is_current(b, now), "also": list(d["service"].get(ip, []))}
                for ip, b in d["bindings"].items() if ip not in dca]
        # addresses where only service accounts signed in: listed too, but they never choose a policy
        extra = [{"ip": ip, **lst[0], "also": lst[1:], "service": True, "current": now - lst[0]["t"] <= USER_TTL}
                 for ip, lst in d["service"].items() if lst and ip not in d["bindings"] and ip not in d["shared"]
                 and ip not in dca]
        # servers: the people who signed in through them, newest first; never a policy
        extra += [{"ip": ip, **lst[0], "also": lst[1:] + list(d["service"].get(ip, [])), "server": True,
                   "current": now - lst[0]["t"] <= USER_TTL} for ip, lst in d["shared"].items() if lst and ip not in dca]
        servers = list(d["servers"])
        dcs = [{"name": k, **v, "ok": now - v.get("last", 0) < 180, **dc_state(v, d["dcs"], now)}
               for k, v in sorted(d["dcs"].items())]
        ignore = list(d["ignore"])
    for r in rows + extra:  # another site's people: shown on request (their traffic only passes through here)
        r["site"] = sites.at_other_site(r["ip"], others, own)
    assigned = assignments({r["ip"]: r for r in rows if not r["site"]}, now)
    rows += extra
    for r in rows:
        r["device"] = ident.admin_name(r["ip"]) or ident.auto_name(r["ip"])
        r["policy"] = assigned.get(r["ip"])
    rows.sort(key=lambda r: -r["t"])
    return {"users": rows, "dcs": dcs, "ignore": ignore, "servers": servers, "ttl": USER_TTL}


def cert_pin() -> str | None:
    """SHA-256 of the box certificate's public key: stays the same when Let's Encrypt renews it."""
    from .certs import pin
    return pin(CERT)


def _box(request: Request) -> str:
    host = request.headers.get("host") or f"{request.url.hostname}:{request.url.port or 443}"
    if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}(:\d{1,5})?|\[[0-9A-Fa-f:.]{2,45}\](:\d{1,5})?", host):
        raise HTTPException(400, "Open the web interface by the box's name or address to get the script.")
    return f"https://{host}"


@router.get("/setup")
def setup(request: Request, user: str = Depends(admin_user)):
    with _LOCK:
        d = _load()
        if not os.path.exists(USERS_FILE):
            _save()
        token = d["token"]
    return {"token": token, "pin": cert_pin(), "box": _box(request)}


@router.get("/script")
def script(request: Request, user: str = Depends(admin_user)):
    pin = cert_pin()
    if not pin:
        raise HTTPException(500, f"Cannot read this box's certificate ({CERT}).")
    with _LOCK:
        token = _load()["token"]
    with open(SCRIPT, encoding="utf-8") as f:
        text = f.read()
    text = text.replace("@BOX@", _box(request)).replace("@TOKEN@", token).replace("@PIN@", pin)
    _audit(user, what="logon-reporter-download")
    # Windows PowerShell 5.1 reads a script without a BOM as the local code page; keep it ASCII with CRLF
    body = text.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii", "replace")
    return Response(body, media_type="application/octet-stream",
                    headers={"Content-Disposition": 'attachment; filename="webfilter-logons.ps1"'})


@router.post("/token")
def new_token(user: str = Depends(current_user)):
    with _LOCK:
        d = _load()
        d["token"] = secrets.token_urlsafe(32)
        _save()
    _audit(user, what="logon-reporter-token")
    return {"ok": True}


class Ignore(BaseModel):
    ignore: list[str] = Field(max_length=500)


@router.put("/ignore")
def set_ignore(body: Ignore, user: str = Depends(current_user)):
    names = sorted({" ".join(x.split()) for x in body.ignore if x.strip()}, key=str.lower)
    if any(len(x) > 128 for x in names):
        raise HTTPException(422, "A name is too long.")
    with _LOCK:
        d = _load()
        d["ignore"] = names
        kept = {}
        for ip, svc in list(d["service"].items()):  # no longer on the list: dropped (they come back when seen)
            d["service"][ip] = [x for x in svc if ignored(x["user"], names)]
            if not d["service"][ip]:
                del d["service"][ip]
        for ip, b in d["bindings"].items():
            if not ignored(b["user"], names):
                kept[ip] = b
                continue
            _note_service(d, ip, {k: b.get(k) for k in ("user", "domain", "t", "dc")})
            # a service account had replaced someone: the person before it comes back
            bf = b.get("before")
            if bf and not ignored(bf["user"], names) and not SKIP.match(bf["user"]):
                kept[ip] = {**{k: bf[k] for k in ("user", "domain", "t", "groups") if k in bf},
                            "how": "before", "dc": b.get("dc")}
        d["bindings"] = kept
        _save()
    write_assign()
    _audit(user, what="logon-ignore", ignore=names)
    return {"ignore": names}


def server_list() -> list[str]:
    with _LOCK:
        return list(_load()["servers"])


def set_device_server(ip: str, mac: str | None, on: bool, user: str) -> None:
    """'What it is: Server' for one device (Devices or Users page): its network card (else its address) on the list."""
    key = mac or ip
    cur = server_list()
    keep = [x for x in cur if x.lower() not in {ip, (mac or "").lower()}]
    set_servers(Servers(servers=keep + ([key] if on else [])), user)


class Servers(BaseModel):
    servers: list[str] = Field(default_factory=list, max_length=200)


@router.put("/servers")
def set_servers(body: Servers, user: str = Depends(admin_user)):
    out, seen = [], set()
    for x in body.servers:
        x = x.strip()
        if not x:
            continue
        if not SERVER_ENTRY.match(x):
            raise HTTPException(422, f"Not an address, subnet or device name: {x[:64]}")
        try:
            n = ipaddress.ip_network(x, strict=False)
            if n.prefixlen == 0:
                raise HTTPException(422, "That would make every address a server.")
            x = str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)
        except ValueError:
            if x.strip("*?") == "":
                raise HTTPException(422, "That would make every device a server.")
        if x.lower() not in seen:
            seen.add(x.lower())
            out.append(x)
    srv = server_matcher(out)
    with _LOCK:
        d = _load()
        d["servers"] = out
        _move_to_servers(d, srv)
        for ip in [ip for ip in d["shared"] if not srv(ip)]:  # taken off the list: the newest is the person there again
            lst = d["shared"].pop(ip)
            if lst and not ignored(lst[0]["user"], d["ignore"]):
                b = {**lst[0], "how": "before"}
                if len(lst) > 1:
                    b["before"] = {k: lst[1][k] for k in ("user", "domain", "t") if k in lst[1]}
                d["bindings"][ip] = b
        _save()
    write_assign()
    _audit(user, what="servers", servers=out)
    return {"servers": out}


@router.delete("/dcs/{name}")
def forget_dc(name: str, user: str = Depends(current_user)):
    with _LOCK:
        d = _load()
        if d["dcs"].pop(name, None) is None:
            raise HTTPException(404, "Unknown domain controller.")
        _save()
    return {"ok": True}


# ---- people: everything about one person on one row (their computers, the servers they signed in through, today) ----
def person_key(user: str) -> str:
    """CORP\\jdoe, jdoe and jdoe@example.org are one person (the name before the @ is the account name in AD)."""
    return user.split("\\")[-1].split("@")[0].strip().lower()


_SLD = {"co", "com", "org", "net", "gov", "ac", "edu", "ne", "or"}


def base_site(name: str) -> str:
    """outlook.office365.com -> office365.com; www.bbc.co.uk -> bbc.co.uk (rough: for a person's top sites)."""
    p = name.rstrip(".").lower().split(".")
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in _SLD:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def directory_names(domains: set[str]) -> tuple[tuple[str, ...], set[str]]:
    """The directory's own names: (domain suffixes such as ".corp.example.com", exact server names). From the sign-ins'
    domains and Settings, Directory (the base DN and each directory server), so a .com domain counts too."""
    from . import directory
    doms = {x.strip(".").lower() for x in domains if "." in x}
    exact: set[str] = set()
    try:
        d = directory.load()
    except Exception:  # noqa: BLE001 - a broken settings file is no reason to fail the page
        d = {"base": "", "servers": []}
    dc = [x.split("=", 1)[1].strip() for x in d.get("base", "").split(",") if x.strip().lower().startswith("dc=")]
    if len(dc) >= 2:
        doms.add(".".join(dc).lower())
    for srv in d.get("servers", []):
        host = re.sub(r"^[a-z]+://", "", str(srv).strip().lower()).split("/")[0]
        host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            if "." in host:
                exact.add(host.rstrip("."))
    return tuple("." + x for x in doms if x), exact


def _today() -> int:
    t = time.localtime()
    return int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, -1)))


def people(detail: str | None = None) -> dict:
    """{people: [...] (A-Z), servers, service, ...}. Each person: names, places (their computers and the servers they
    signed in through), policy, and today's lookups on their computers; `detail` (a person key): more for that one."""
    from . import activity
    u = get_users("")
    by: dict[str, dict] = {}
    servers, service_only = [], []

    def person(name: str) -> dict:
        k = person_key(name)
        return by.setdefault(k, {"key": k, "names": [], "places": [], "t": 0, "current": False, "site": None,
                                 "policy": None, "domain": ""})

    def add(p: dict, name: str, place: dict) -> None:
        if name not in p["names"]:
            p["names"].append(name)
        p["places"].append(place)
        p["t"] = max(p["t"], place["t"])
        p["current"] = p["current"] or place["current"]

    now = int(time.time())
    with _LOCK:
        ign = list(_load()["ignore"])
    for r in u["users"]:
        if r.get("service"):
            service_only.append(r)
            continue
        if r.get("server"):
            servers.append(r)
            for x in [r, *r.get("also", [])]:
                if ignored(x["user"], ign):
                    continue
                add(person(x["user"]), x["user"], {"kind": "server", "ip": r["ip"], "device": r["device"], "t": x["t"],
                                                   "dc": x.get("dc"), "current": now - x["t"] <= USER_TTL})
            continue
        p = person(r["user"])
        add(p, r["user"], {"kind": "computer", "ip": r["ip"], "device": r["device"], "t": r["t"], "dc": r.get("dc"),
                           "current": r["current"], "policy": r["policy"], "how": r.get("how"),
                           "also": [a["user"] for a in r.get("also", [])]})
        p["domain"] = p["domain"] or r.get("domain", "")
        p["site"] = p["site"] or r.get("site")
        if r.get("groups") and len(r["groups"]) > len(p.get("groups", [])):
            p["groups"] = r["groups"]
    # "What it is" for each place: the same per-device setting as on the Devices page
    from .devices import Ident, iot_ips
    ident = Ident()
    iots = iot_ips(ident)
    for p in by.values():
        for x in p["places"]:
            x["role"] = "server" if x["kind"] == "server" else "iot" if x["ip"] in iots else "normal"
            x["mac_known"] = x["ip"] in ident.mac_of
    for p in by.values():
        p["places"].sort(key=lambda x: (x["kind"] != "computer", not x["current"], -x["t"]))
        pcs = [x for x in p["places"] if x["kind"] == "computer"]
        live = [x for x in pcs if x["current"]] or pcs
        p["policy"] = live[0]["policy"] if live else None
        p["names"].sort(key=lambda n: ("@" in n or "\\" in n, n.lower()))
        if detail != p["key"]:
            p.pop("groups", None)
    # today, on their own computers (a server's traffic is the server's, not theirs)
    owner = {x["ip"]: p["key"] for p in by.values() for x in p["places"] if x["kind"] == "computer" and not p["site"]}
    since = _today()
    # the domain's own names (CORP.EXAMPLE, *.local, reverse lookups): Windows talking to the domain controllers,
    # not a site anyone visits
    own, exact = directory_names({p["domain"] for p in by.values()})

    def internal(name: str) -> bool:
        n = "." + name.rstrip(".").lower()
        return ("." not in n[1:] or n[1:] in exact
                or n.endswith((".local", ".lan", ".arpa", ".internal", ".home.arpa") + own))
    st = {k: {"lookups": 0, "blocked": 0, "would": 0, "sites": set(), "hours": [0] * 24, "bytes": 0, "top": {},
              "cats": {}, "recent": []} for k in set(owner.values())}
    for e in reversed(activity.STORE.snapshot()):
        if e.t < since:
            break
        k = owner.get(e.client)
        if not k:
            continue
        s = st[k]
        if e.kind == "end":
            s["bytes"] += e.bytes_up + e.bytes_down
            continue
        if e.action in activity.BLOCKED and e.category != "quic":  # (QUIC is turned off so browsers use HTTPS the
            s["would" if e.action == "audit" else "blocked"] += 1   # filter can see: nothing is kept from anyone)
            c = e.category or "other"
            s["cats"][c] = s["cats"].get(c, 0) + 1
            if k == detail and len(s["recent"]) < 8:
                s["recent"].append({"t": e.t, "site": e.site, "action": e.action, "category": e.category,
                                    "device": next((x["device"] or x["ip"] for x in by[k]["places"] if x["ip"] == e.client), e.client)})
        if e.kind != "dns":
            continue
        s["lookups"] += 1
        s["hours"][time.localtime(e.t).tm_hour] += 1
        if internal(e.site):
            continue
        b = base_site(e.site)
        s["sites"].add(b)
        if e.action not in activity.BLOCKED:
            s["top"][b] = s["top"].get(b, 0) + 1
    for k, s in st.items():
        p = by[k]
        p["today"] = {"lookups": s["lookups"], "blocked": s["blocked"], "would": s["would"], "sites": len(s["sites"]),
                      "hours": s["hours"], "bytes": s["bytes"],
                      "top": sorted(s["top"].items(), key=lambda kv: -kv[1])[:8 if k == detail else 3],
                      "categories": sorted(s["cats"].items(), key=lambda kv: -kv[1])[:6]}
        if k == detail:
            p["today"]["recent_blocks"] = s["recent"]
    # open alerts (warning and worse, not marked handled) on their computers: a badge on the row
    try:
        from . import wall
        al = [a for a in wall.feed(box={})["alerts"] if a.get("device") and wall.LEVELS[a["level"]] <= wall.LEVELS["warning"]]
    except Exception:  # noqa: BLE001 - the people list must not fail for this
        al = []
    for p in by.values():
        ips = {x["ip"] for x in p["places"] if x["kind"] == "computer"}
        mine = [a for a in al if a["device"] in ips]
        if mine:
            p["alerts"] = {"count": len(mine), "level": min((a["level"] for a in mine), key=lambda v: wall.LEVELS[v]),
                           "devices": sorted({a["device"] for a in mine})}
    out = sorted(by.values(), key=lambda p: (p["key"], -p["t"]))
    return {"people": out, "servers": servers, "service": service_only, "dcs": u["dcs"], "ignore": u["ignore"],
            "server_list": u["servers"], "ttl": USER_TTL, "since": since}


@router.get("/people")
def get_people(user: str = Depends(current_user)):
    return people()


@router.get("/people/{key}")
def get_person(key: str, user: str = Depends(current_user)):
    d = people(person_key(key))
    p = next((x for x in d["people"] if x["key"] == person_key(key)), None)
    if not p:
        raise HTTPException(404, "Nobody of that name has signed in lately.")
    return p
