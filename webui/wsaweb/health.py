"""The box's ports and hardware health, read-only.

Ports: each wired port's role (WAN / LAN from the bridge, management = the default route's port), link, speed and
live traffic (from the kernel's counters), and which way traffic goes now: through the filter (inline), around it
on the relays (hardware bypass) or straight through the bridge.

Health: temperatures and fans from the kernel's sensor drivers (/sys/class/hwmon), and the disks: space, and
SMART (smartctl, read-only, at most every 30 minutes). Problems become box alerts on the wall screen: overheating,
a fan that stopped, a failing or nearly full disk.
"""
import glob
import json
import os
import re
import shlex
import shutil
import subprocess
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import admin_user, audit, current_user

SYS_NET = os.environ.get("WSA_SYSFS", "/sys/class/net")
HWMON = os.environ.get("WSA_HWMON", "/sys/class/hwmon")
SYS_BLOCK = os.environ.get("WSA_SYS_BLOCK", "/sys/block")
SMARTCTL = shlex.split(os.environ.get("WSA_SMARTCTL", "smartctl"))
ROOT_FS = os.environ.get("WSA_ROOT_FS", "/")
SMART_EVERY = 1800

# swapping WAN and LAN runs the root tool through systemd-run (outside the web interface's sandbox)
BRIDGE_SWAP = shlex.split(os.environ.get("WSA_BRIDGE_SWAP",
                                         "systemd-run --wait --pipe --collect --quiet /usr/local/sbin/wsa-bridge swap"))

BRIDGE_CONFIRM = shlex.split(os.environ.get("WSA_BRIDGE_CONFIRM",
                                            "systemd-run --wait --pipe --collect --quiet /usr/local/sbin/wsa-bridge confirm"))

BRIDGE_APPLY = shlex.split(os.environ.get("WSA_BRIDGE_APPLY",
                                          "systemd-run --wait --pipe --collect --quiet /usr/local/sbin/wsa-bridge apply"))
# the second pair: wsa-bridge add-pair / remove-pair (the subcommand is added)
BRIDGE_PAIR = shlex.split(os.environ.get("WSA_BRIDGE_PAIR",
                                         "systemd-run --wait --pipe --collect --quiet /usr/local/sbin/wsa-bridge"))
PORTS_SUGGESTED = os.environ.get("WSA_PORTS_SUGGESTED", "/etc/wsa/ports.suggested")
REVERT_SECS = 120       # wsa-bridge removes an unconfirmed bridge this long after `apply`
PORT_NAME = re.compile(r"[A-Za-z0-9_.-]{1,15}")

router = APIRouter(prefix="/api/health")
_lock = threading.Lock()
_rates: dict[str, tuple[float, int, int]] = {}      # port -> (time, rx bytes, tx bytes) at the last look
_spinning: set[str] = set()                         # fans seen turning (unused headers read 0 all the time)
_smart: dict[str, tuple[float, dict | None]] = {}   # disk -> (when, SMART summary)


def _read(path: str, default: str = "") -> str:
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return default


def _int(path: str) -> int | None:
    try:
        return int(_read(path))
    except ValueError:
        return None


# ---- ports ----

def mgmt_port() -> str:
    if os.environ.get("WSA_MGMT") is not None:
        return os.environ["WSA_MGMT"]
    try:
        out = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    m = re.search(r"\bdev (\S+)", out)
    return m.group(1) if m else ""


def ports(now: float | None = None) -> list[dict]:
    from .status import _kv
    now = now or time.time()
    conf = _kv(os.environ.get("WSA_BRIDGE_CONF", "/etc/wsa/bridge"))
    mg = mgmt_port()
    out = []
    try:
        names = sorted(os.listdir(SYS_NET))
    except OSError:
        names = []
    rows = []
    for n in names:
        p = os.path.join(SYS_NET, n)
        if n == "lo" or not os.path.exists(os.path.join(p, "device")) or os.path.isdir(os.path.join(p, "wireless")) \
                or os.path.isdir(os.path.join(p, "bridge")) or _read(os.path.join(p, "type")) != "1":
            continue
        rows.append((os.path.realpath(os.path.join(p, "device")), n, p))
    for _, n, p in sorted(rows):
        role = next((k for k in ("wan", "lan", "wan2", "lan2") if conf.get(k) == n), "mgmt" if n == mg else None)
        carrier = _int(os.path.join(p, "carrier"))
        speed = _int(os.path.join(p, "speed")) if carrier else None
        rx, tx = _int(os.path.join(p, "statistics", "rx_bytes")) or 0, _int(os.path.join(p, "statistics", "tx_bytes")) or 0
        with _lock:
            last = _rates.get(n)
            _rates[n] = (now, rx, tx)
        rate = None
        if last and now - last[0] >= 0.5 and rx >= last[1] and tx >= last[2]:
            dt = now - last[0]
            rate = {"rx": int((rx - last[1]) / dt), "tx": int((tx - last[2]) / dt)}
        up = (int(_read(os.path.join(p, "flags"), "0"), 16) & 1) == 1 if _read(os.path.join(p, "flags")) else False
        out.append({"name": n, "role": role, "up": up, "link": bool(carrier) if up else False,
                    "speed": speed if speed and speed > 0 else None, "duplex": _read(os.path.join(p, "duplex")) or None,
                    "driver": os.path.basename(os.path.realpath(os.path.join(p, "device", "driver"))) or None,
                    "rx": rx, "tx": tx, "rate": rate,
                    "in_bridge": os.path.basename(os.path.realpath(os.path.join(p, "master"))) in ("br0", "br1")
                    if os.path.exists(os.path.join(p, "master")) else False})
    return out


def _bridge_address(old: str) -> str:
    """The bridge's own IPv4 address from DHCP (not the old address kept on it for the trial)."""
    try:
        out = subprocess.run(["ip", "-j", "-4", "addr", "show", "dev", "br0", "scope", "global"],
                             capture_output=True, text=True, timeout=5).stdout
        for link in json.loads(out or "[]"):
            for a in link.get("addr_info", []):
                if a.get("local") and a.get("local") != old:
                    return a["local"]
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return ""


def path() -> dict:
    """Which way WAN-LAN traffic goes now."""
    from .status import GUARD_STATE, _kv, bridge
    from .bypass import configured, configured_pairs, suggested
    g = _kv(GUARD_STATE)
    hw = configured() != "none"
    br = bridge()
    mode = g.get("mode") or "unknown"
    if not br.get("up"):
        way = "none"            # no bridge: the box filters nothing on WAN-LAN
    elif not br.get("link", True):
        # Bridge set up but no link on its ports: with a relay board at rest, the relays join WAN and LAN. With the
        # guard holding the relays inline, they are not: no link then means no cable.
        way = "nolink" if hw and mode == "inline" else "relays" if hw or suggested()[0] else "nolink"
    elif hw and mode == "bypass":
        way = "relays"          # the relay board joins WAN and LAN; the filter is out of the path
    elif mode == "bypass":
        way = "unfiltered"      # through the bridge, but the filter steps aside (software fail-open)
    else:
        way = "filter"
    from . import bypass
    testing = bypass._test.get("phase") in ("inline", "releasing")
    if testing and bypass._test.get("phase") == "inline" and br.get("link"):
        way = "filter"          # the bypass test has put the box inline: traffic runs through the bridge
    # `wsa-bridge apply` without `wsa-bridge confirm`: the bridge is removed again 2 minutes after it was set up
    state = _kv(os.environ.get("WSA_BRIDGE_CONF", "/etc/wsa/bridge"))
    pending = bool(br.get("up")) and state.get("confirmed") == "no"
    revert_in = None
    if pending and (state.get("applied") or "").isdigit():
        revert_in = max(0, int(state["applied"]) + REVERT_SECS - int(time.time()))
    sugg = _kv(PORTS_SUGGESTED) if way == "none" else {}
    return {"way": way, "mode": mode, "reason": g.get("reason"), "hardware_bypass": hw, "bridge": bool(br.get("up")),
            "unconfirmed": pending, "revert_in": revert_in,
            "suggested": {"wan": sugg.get("wan") or None, "lan": sugg.get("lan") or None},
            "mgmt_on_bridge": bool(state.get("mgmt")),
            # a two-port box whose router gave the bridge a new address: the old one works until the bridge is kept
            "old_address": state.get("old") or None,
            "new_address": (_bridge_address(state["old"]) or None) if state.get("old") and br.get("up") else None,
            "testing": bypass._test.get("phase") if testing else None,
            "pair2": pair2(state, g, configured_pairs() >= 2)}


def pair2(state: dict, g: dict, hw: bool) -> dict | None:
    """The second bridge pair (br1, a 4-port bypass card's second pair), if set up: its ports and which way its
    traffic goes. The guard switches both pairs together, so its mode is the first pair's."""
    if not state.get("wan2"):
        return None
    from .status import bridge
    br = bridge(2)
    mode = g.get("mode") or "unknown"
    # no link on its ports: on the relays, unless the guard holds them inline (then there is just no cable)
    way = ("none" if not br.get("up") else "relays" if not br.get("link", True) and hw and mode != "inline" else
           "nolink" if not br.get("link", True) else "relays" if hw and mode == "bypass" else
           "unfiltered" if mode == "bypass" else "filter")
    return {"wan": state.get("wan2"), "lan": state.get("lan2"), "way": way, "up": bool(br.get("up")),
            "unconfirmed": state.get("confirmed2") == "no"}


def orientation(now: float | None = None) -> dict | None:
    """Do WAN and LAN look the wrong way round? From the device detector: which side the box's own gateway (the
    router) was heard on, backed up by where most devices are. None when there is no bridge or nothing to go on."""
    from .status import bridge
    from . import devices
    b = bridge()
    if not b.get("members") or not b.get("link", True):
        return None     # nothing plugged in (or no bridge): no way round to judge
    now = now or time.time()
    recent = now - 86400
    sense = devices.sense_devices()
    gw = devices.gateways()
    mine = devices.own_macs()
    roles = devices.port_roles(second=False)   # the first pair's ports only: Swap WAN and LAN is about those
    router = None
    for mac, rec in sense.items():
        side = roles.get(rec.get("port") or "") if rec.get("port") else devices.side_of(rec, roles)
        if mac in mine or not side or (rec.get("last") or 0) < recent:
            continue
        if gw & set(rec.get("ips") or {}):
            router = {"ip": sorted(gw & set(rec["ips"]))[0], "side": side}
            break
    count = {"lan": 0, "wan": 0}
    for mac, rec in sense.items():
        side = roles.get(rec.get("port") or "") if rec.get("port") else devices.side_of(rec, roles)
        if mac not in mine and side in count and (rec.get("last") or 0) >= recent:
            count[side] += 1
    if router:
        suspect = router["side"] == "lan"
        why = "router" if suspect else None
    else:
        # nothing heard from the router: only many devices outside and almost none behind the filter
        suspect = count["wan"] >= 5 and count["lan"] <= 1
        why = "devices" if suspect else None
    return {"suspect": suspect, "why": why, "router": router, "lan_devices": count["lan"], "wan_devices": count["wan"]}


def orientation_alert(now: int) -> list[dict]:
    try:
        o = orientation(now)
    except Exception:       # never let this break the wall screen
        return []
    if not o or not o["suspect"]:
        return []
    detail = (f"Your router ({o['router']['ip']}) is on the LAN port." if o["why"] == "router" else
              f"{o['wan_devices']} devices are on the WAN side and {o['lan_devices']} on the LAN side.")
    return [{"id": "ports|swapped", "kind": "hardware", "level": "serious", "title": "WAN and LAN look the wrong way round",
             "detail": detail + " The filter checks the LAN side. Status page, Ports: Swap WAN and LAN, or swap the "
                                "two cables at the box.", "last": now, "box": True}]


# ---- health ----

def _chip_kind(name: str) -> str:
    n = name.lower()
    if n in ("coretemp", "k10temp", "zenpower", "cpu_thermal"):
        return "CPU"
    if n in ("nvme", "drivetemp"):
        return "Disk"
    if n.startswith(("nct", "it87", "w83", "f71", "acpitz", "pch_")):
        return "Board"
    return name


def sensors() -> dict:
    temps, fans = [], []
    for h in sorted(glob.glob(os.path.join(HWMON, "hwmon*"))):
        chip = _read(os.path.join(h, "name")) or os.path.basename(h)
        kind = _chip_kind(chip)
        for f in sorted(glob.glob(os.path.join(h, "temp*_input"))):
            base = f[:-len("_input")]
            v = _int(f)
            # 125 °C and over: no sensor wired to that input (Nuvoton chips read 127 or 128 then), not a hot box
            if v is None or v <= -40000 or v >= 125000:
                continue
            mx, crit = _int(base + "_max"), _int(base + "_crit")
            temps.append({"id": f"{chip}/{os.path.basename(base)}", "chip": kind,
                          "label": _read(base + "_label") or kind, "c": round(v / 1000, 1),
                          "max": round(mx / 1000) if mx and 20000 < mx < 150000 else None,
                          "crit": round(crit / 1000) if crit and 20000 < crit < 150000 else None})
        for f in sorted(glob.glob(os.path.join(h, "fan*_input"))):
            base = f[:-len("_input")]
            rpm = _int(f)
            if rpm is None:
                continue
            fid = f"{chip}/{os.path.basename(base)}"
            with _lock:
                if rpm > 0:
                    _spinning.add(fid)
                seen = fid in _spinning
            if rpm == 0 and not seen:
                continue        # an unused fan header
            fans.append({"id": fid, "label": _read(base + "_label") or f"Fan {os.path.basename(base)[3:]}",
                         "rpm": rpm, "stopped": rpm == 0})
    # the CPU's package temperature first, then the hottest of the rest
    temps.sort(key=lambda t: (t["chip"] != "CPU", "package" not in t["label"].lower(), -t["c"]))
    return {"temps": temps, "fans": fans}


def _smart_of(dev: str) -> dict | None:
    try:
        r = subprocess.run([*SMARTCTL, "-j", "-H", "-A", "-i", f"/dev/{dev}"], capture_output=True, text=True, timeout=20)
        d = json.loads(r.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if not d.get("smart_status") and not d.get("ata_smart_attributes") and not d.get("nvme_smart_health_information_log"):
        return None
    attrs = {a.get("id"): a for a in (d.get("ata_smart_attributes") or {}).get("table", [])}

    def raw(i):
        a = attrs.get(i)
        return (a.get("raw") or {}).get("value") if a else None

    nv = d.get("nvme_smart_health_information_log") or {}
    wear = None
    if nv.get("percentage_used") is not None:
        wear = nv["percentage_used"]
    else:
        for i in (177, 231, 233, 202):          # SSD life left (normalised value counts down from 100)
            if i in attrs and isinstance(attrs[i].get("value"), int) and 0 < attrs[i]["value"] <= 100:
                wear = 100 - attrs[i]["value"]
                break
    return {"passed": (d.get("smart_status") or {}).get("passed"),
            "hours": (d.get("power_on_time") or {}).get("hours") or nv.get("power_on_hours"),
            "reallocated": raw(5), "pending": raw(197), "uncorrectable": raw(198),
            "media_errors": nv.get("media_errors"), "wear": wear,
            "temp": (d.get("temperature") or {}).get("current")}


def disks(now: float | None = None) -> list[dict]:
    now = now or time.time()
    out = []
    for b in sorted(glob.glob(os.path.join(SYS_BLOCK, "*"))):
        dev = os.path.basename(b)
        if re.match(r"(loop|ram|zram|dm-|sr|md|nbd)", dev) or not os.path.exists(os.path.join(b, "device")):
            continue
        size = (_int(os.path.join(b, "size")) or 0) * 512
        if not size:
            continue
        with _lock:
            when, sm = _smart.get(dev, (0.0, None))
        if now - when >= SMART_EVERY:
            sm = _smart_of(dev) if shutil.which(SMARTCTL[0]) else None
            with _lock:
                _smart[dev] = (now, sm)
        out.append({"name": dev, "model": _read(os.path.join(b, "device", "model")) or None, "size": size,
                    "ssd": _read(os.path.join(b, "queue", "rotational")) == "0", "smart": sm})
    return out


def space() -> dict | None:
    try:
        u = shutil.disk_usage(ROOT_FS)
    except OSError:
        return None
    return {"total": u.total, "used": u.used, "free": u.free}


def problems(s: dict, ds: list[dict], sp: dict | None) -> list[dict]:
    """[{id, level, title, detail}] for the wall screen and the cards."""
    out = []
    for t in s["temps"]:
        lim = t["crit"] or t["max"]
        if t["crit"] and t["c"] >= t["crit"]:
            out.append({"id": "temp|" + t["id"], "level": "critical", "title": f"{t['label']} is overheating",
                        "detail": f"{t['c']:.0f} °C (its limit is {t['crit']} °C). Check the fans and the air flow."})
        elif lim and t["c"] >= lim - 5:
            out.append({"id": "temp|" + t["id"], "level": "serious", "title": f"{t['label']} is running hot",
                        "detail": f"{t['c']:.0f} °C (its limit is {lim} °C). Check the fans and the air flow."})
    for f in s["fans"]:
        if f["stopped"]:
            out.append({"id": "fan|" + f["id"], "level": "critical", "title": f"{f['label']} has stopped",
                        "detail": "It was turning earlier. The box can overheat: check the fan."})
    for d in ds:
        sm = d.get("smart") or {}
        name = d["model"] or d["name"]
        if sm.get("passed") is False:
            out.append({"id": "disk|" + d["name"], "level": "critical", "title": f"Disk {d['name']} is failing",
                        "detail": f"{name}: its own health check says it is failing. Back up the settings (Settings, "
                                  "Backup) and replace the disk."})
        elif (sm.get("pending") or 0) > 0 or (sm.get("uncorrectable") or 0) > 0 or (sm.get("media_errors") or 0) > 0:
            out.append({"id": "disk|" + d["name"], "level": "serious", "title": f"Disk {d['name']} has unreadable sectors",
                        "detail": f"{name}: a sign it is wearing out. Back up the settings and plan to replace it."})
        elif sm.get("wear") is not None and sm["wear"] >= 90:
            out.append({"id": "disk|" + d["name"], "level": "warning", "title": f"Disk {d['name']} is nearly worn out",
                        "detail": f"{name}: {sm['wear']}% of its rated life used. Plan to replace it."})
    if sp and sp["total"]:
        pct = sp["used"] * 100 / sp["total"]
        if pct >= 90:
            out.append({"id": "space", "level": "critical" if pct >= 97 else "serious", "title": "The disk is nearly full",
                        "detail": f"{pct:.0f}% used. Logs are kept here: shorten how long they are kept, or use a "
                                  "bigger disk."})
    return out


def box_alert(now: int) -> list[dict]:
    try:
        s, ds, sp = sensors(), disks(), space()
    except Exception:       # never let a sensor quirk break the wall screen
        return []
    return [{"id": "hw|" + p["id"], "kind": "hardware", "level": p["level"], "title": p["title"],
             "detail": p["detail"], "last": now, "box": True} for p in problems(s, ds, sp)] + orientation_alert(now)


@router.get("/ports")
def get_ports(user: str = Depends(current_user)):
    return {"ports": ports(), "path": path(), "orientation": orientation(), "time": int(time.time())}


@router.get("")
def get_health(user: str = Depends(current_user)):
    s, ds, sp = sensors(), disks(), space()
    return {**s, "disks": ds, "space": sp, "problems": problems(s, ds, sp), "smartctl": bool(shutil.which(SMARTCTL[0]))}


class BridgeSetup(BaseModel):
    wan: str = Field(max_length=15)
    lan: str = Field(max_length=15)


@router.post("/bridge")
def setup_bridge(b: BridgeSetup, user: str = Depends(admin_user)):
    """Put two ports into the filtering bridge (wsa-bridge apply). It is removed again after 2 minutes unless kept
    (POST /confirm), so a bridge that cuts this page off undoes itself."""
    if os.path.isdir(os.path.join(SYS_NET, "br0", "bridge")):
        raise HTTPException(409, "The bridge is already set up.")
    ps = ports()
    free = {p["name"] for p in ps if p["role"] != "mgmt"}
    if len(free) < 2:  # a two-port box: the management port joins the bridge and its address moves onto it
        free |= {p["name"] for p in ps if p["role"] == "mgmt"}
    for n in (b.wan, b.lan):
        if not PORT_NAME.fullmatch(n) or n not in free:
            raise HTTPException(422, f"{n} is not a free network port on this box.")
    if b.wan == b.lan:
        raise HTTPException(422, "WAN and LAN must be different ports.")
    try:
        r = subprocess.run([*BRIDGE_APPLY, b.wan, b.lan], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        raise HTTPException(500, f"Could not set up the bridge: {e}")
    if r.returncode:
        msg = [x for x in (r.stderr or r.stdout).strip().splitlines() if x.strip()]
        raise HTTPException(409, " ".join(x.strip() for x in msg[-2:]).removeprefix("Error: ") or "Setting up the bridge failed.")
    audit(user, "bridge-apply", wan=b.wan, lan=b.lan, two_port=bool({b.wan, b.lan} & {p["name"] for p in ps if p["role"] == "mgmt"}))
    return {"ok": True}


@router.post("/bridge/pair")
def setup_pair(b: BridgeSetup, user: str = Depends(admin_user)):
    """A second filtered segment (wsa-bridge add-pair): two more ports in a bridge of their own (br1). Removed again
    after 2 minutes unless kept (POST /confirm)."""
    from .status import _kv
    conf = _kv(os.environ.get("WSA_BRIDGE_CONF", "/etc/wsa/bridge"))
    if not conf.get("wan"):
        raise HTTPException(409, "Set up the first bridge first.")
    if conf.get("wan2"):
        raise HTTPException(409, "The second pair is already set up.")
    from .connection import CAPTURE
    watch = _kv(CAPTURE).get("lan")     # the watch-only mirror port is not free either
    free = {p["name"] for p in ports() if p["role"] is None and p["name"] != watch}
    for n in (b.wan, b.lan):
        if not PORT_NAME.fullmatch(n) or n not in free:
            raise HTTPException(422, f"{n} is not a free network port on this box.")
    if b.wan == b.lan:
        raise HTTPException(422, "WAN and LAN must be different ports.")
    try:
        r = subprocess.run([*BRIDGE_PAIR, "add-pair", b.wan, b.lan], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        raise HTTPException(500, f"Could not set up the second pair: {e}")
    if r.returncode:
        msg = [x for x in (r.stderr or r.stdout).strip().splitlines() if x.strip()]
        raise HTTPException(409, " ".join(x.strip() for x in msg[-2:]).removeprefix("Error: ") or "Setting up the second pair failed.")
    audit(user, "bridge-add-pair", wan=b.wan, lan=b.lan)
    return {"ok": True}


@router.delete("/bridge/pair")
def remove_pair(user: str = Depends(admin_user)):
    """Take the second pair out (its two ports leave br1; the first pair is not touched)."""
    from .bypass import configured
    if configured() != "none":
        raise HTTPException(409, "Hardware bypass is on: turn it off first (the card switches both pairs).")
    try:
        r = subprocess.run([*BRIDGE_PAIR, "remove-pair"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise HTTPException(500, f"Could not remove the second pair: {e}")
    if r.returncode:
        msg = (r.stderr or r.stdout).strip().splitlines()
        raise HTTPException(500, (msg[-1] if msg else "Removing the second pair failed.").removeprefix("Error: "))
    audit(user, "bridge-remove-pair")
    return {"ok": True}


@router.post("/confirm")
def confirm_bridge(user: str = Depends(admin_user)):
    """Keep a bridge set up with `wsa-bridge apply` (otherwise it is removed again after 2 minutes)."""
    try:
        r = subprocess.run(BRIDGE_CONFIRM, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise HTTPException(500, f"Could not keep the bridge: {e}")
    if r.returncode:
        msg = (r.stderr or r.stdout).strip().splitlines()
        raise HTTPException(409, (msg[-1] if msg else "Could not keep the bridge.").removeprefix("Error: "))
    audit(user, "bridge-confirm")
    return {"ok": True}


@router.post("/swap")
def swap_ports(pair: int = 1, user: str = Depends(admin_user)):
    """The cables are the other way round: the other bridge port is WAN. The bridge stays up (no interruption).
    pair=2: the second pair's ports."""
    from .status import bridge
    if pair not in (1, 2):
        raise HTTPException(422, "pair is 1 or 2")
    b = bridge(pair)
    if not b.get("members"):
        raise HTTPException(409, "The bridge is not set up." if pair == 1 else "The second pair is not set up.")
    try:
        r = subprocess.run([*BRIDGE_SWAP, *(["2"] if pair == 2 else [])], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise HTTPException(500, f"Could not swap the ports: {e}")
    if r.returncode:
        msg = (r.stderr or r.stdout).strip().splitlines()
        raise HTTPException(500, (msg[-1] if msg else "Swapping failed.").removeprefix("Error: "))
    audit(user, "bridge-swap", result=r.stdout.strip()[-200:])
    return {"ok": True, "message": r.stdout.strip()}
