"""Ready to go live? One list of what to check before the box goes inline on a production network (or before
switching from Audit only to Block). Read-only: every line is read live from the box; nothing is changed here.

Each check: {id, state, title, detail, link}. state is ok, warn (worth a look, does not stop going live), bad (fix
first) or info. ready = no bad."""
import glob
import os
import time

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from .auth import admin_user, current_user

router = APIRouter(prefix="/api/golive")
SECURITY = ("malware", "phishing")
LIST_FRESH = 3 * 86400
BACKUP_FRESH = 2 * 86400


def _c(id_: str, state: str, title: str, detail: str, link: str = "") -> dict:
    return {"id": id_, "state": state, "title": title, "detail": detail, "link": link}


def _ago(secs: float) -> str:
    secs = max(0, int(secs))
    if secs < 120:
        return "just now"
    if secs < 3600:
        return f"{secs // 60} minutes ago"
    if secs < 2 * 86400:
        return f"{secs // 3600} hours ago"
    return f"{secs // 86400} days ago"


def _bridge(br: dict) -> dict:
    if br.get("up") and br.get("confirmed"):
        return _c("bridge", "ok", "Network bridge set up",
                  f"WAN {br.get('wan')} (to the router), LAN {br.get('lan')} (to the network).", "#/status")
    if br.get("up"):
        return _c("bridge", "bad", "Network bridge not confirmed",
                  "Once the network works through the box, run sudo wsa-bridge confirm on the box. Until then it "
                  "undoes itself.", "#/status")
    return _c("bridge", "bad", "No network bridge",
              "Set it up on the box with sudo wsa-bridge apply WAN LAN, then sudo wsa-bridge confirm.", "#/status")


def _orientation(o: dict | None) -> dict:
    if o is None:
        return _c("ports", "warn", "WAN and LAN not checked", "Needs the bridge first.", "#/status")
    if o.get("suspect"):
        why = (f"The router ({o['router']['ip']}) is heard on the LAN port." if o.get("why") == "router"
               else f"{o['wan_devices']} devices on the WAN side and {o['lan_devices']} on the LAN side.")
        return _c("ports", "bad", "WAN and LAN look the wrong way round",
                  why + " Check the cables, or press Swap ports on the Status page (Ports).", "#/status")
    if o.get("router"):
        return _c("ports", "ok", "WAN and LAN the right way round",
                  f"The router ({o['router']['ip']}) is on the WAN side.", "#/status")
    return _c("ports", "warn", "WAN and LAN not confirmed yet",
              "The router has not been heard yet (it shows within a few minutes of traffic). Check that the router "
              "cable is in the WAN port.", "#/status")


def _path(p: dict) -> dict:
    way = p.get("way")
    if way == "filter":
        return _c("path", "ok", "Traffic goes through the filter", "Both ports have a link and the filter is inline.",
                  "#/status")
    if way == "relays":
        return _c("path", "warn", "On hardware bypass",
                  "The relays join WAN and LAN: the network works, nothing is filtered. Check both cables and the Ports card on "
                  "the Status page.", "#/status")
    if way == "unfiltered":
        return _c("path", "bad", "The filter has stepped aside",
                  f"Traffic passes unfiltered ({p.get('reason') or 'fail-open'}). See the Status page.", "#/status")
    if way == "nolink":
        return _c("path", "bad", "No link on the bridge ports", "Check both cables.", "#/status")
    return _c("path", "bad", "Nothing goes through the box", "The bridge is not up.", "#/status")


def _services(sv: dict) -> dict:
    need = ("wsa-dns", "wsa-guard", "wsa-blockpage")
    down = [s for s in need if sv.get(s) != "active"]
    if down:
        return _c("services", "bad", "Filter services not running",
                  ", ".join(down) + " not running. The Status page shows them; sudo systemctl status NAME on the box "
                  "says why.", "#/status")
    if sv.get("wsa-sense") != "active":
        return _c("services", "warn", "Device detector not running",
                  "The filter runs, but devices are not detected (wsa-sense).", "#/status")
    return _c("services", "ok", "Filter services running", "Filter, guard, block page and device detector.", "#/status")


def _last_bypass_test() -> dict | None:
    from .adminlog import _tail
    tests = [r for r in _tail() if r.get("action") == "hardware-bypass" and r.get("test")]
    return tests[-1] if tests else None


def _bypass(b: dict, now: float) -> dict:
    last = _last_bypass_test()
    when = f" Last test: {last['test']}, {_ago(now - last.get('t', 0))}." if last else ""
    if b.get("enabled"):
        return _c("bypass", "ok", "Hardware bypass on",
                  "If the box fails or loses power, the relays join WAN and LAN." + when, "#/status")
    if b.get("available"):
        return _c("bypass", "warn", "Hardware bypass off",
                  "This box has a relay board. Test it and turn it on, so the network keeps working if the box "
                  "fails." + when, "#/status")
    return _c("bypass", "info", "No hardware bypass",
              "No relay board: if the box fails or loses power, the network stops until it is back or bypassed by "
              "hand. (If the filter fails, the box still lets traffic through.)", "#/status")


def _security(have: dict, blocked: set, now: float) -> dict:
    missing = [c for c in SECURITY if c not in have]
    stale = [c for c in SECURITY if c in have and now - have[c] > LIST_FRESH]
    off = [c for c in SECURITY if c not in blocked]
    if missing or off:
        what = []
        if missing:
            what.append("not downloaded: " + ", ".join(missing))
        if off:
            what.append("not blocked: " + ", ".join(off))
        return _c("security", "bad", "Threat lists not ready", "; ".join(what).capitalize() + ". Getting started, "
                  "step 2, does both.", "#/setup")
    if stale:
        return _c("security", "warn", "Threat lists out of date",
                  ", ".join(stale).capitalize() + " not updated for over 3 days. Check Category lists on the Status page.", "#/status")
    newest = min(have[c] for c in SECURITY)
    return _c("security", "ok", "Threat lists downloaded and blocked",
              f"Malware and phishing, updated {_ago(now - newest)}.", "#/status")


def _mode(m: str) -> dict:
    text = {"audit": ("Audit only", "Nothing is blocked; what would be is logged. Safe to go live like this, then "
                      "check Reports for a few days before Block."),
            "warn": ("Warn", "People see a warning page and can carry on. Security threats stay blocked."),
            "block": ("Block", "The policy is enforced from the moment the box is inline.")}.get(m, (m, ""))
    return _c("mode", "info", "Mode: " + text[0], text[1], "#/setup")


def _clock() -> dict:
    from .settings import _show
    s = _show("show")
    if not s:
        return _c("clock", "warn", "Clock not checked", "timedatectl did not answer.", "#/settings?tab=time")
    zone = s.get("Timezone") or "?"
    if s.get("NTPSynchronized") == "yes":
        return _c("clock", "ok", "Clock synchronised",
                  f"Time zone {zone}. Schedules and reports use this clock.", "#/settings?tab=time")
    return _c("clock", "warn", "Clock not synchronised",
              f"Time zone {zone}. Schedules, reports and certificates need the right time: check the time servers "
              "in Settings.", "#/settings?tab=time")


def _backup(now: float) -> dict:
    from .adminlog import _tail
    from .backup import BACKUPS
    kept = sorted(glob.glob(os.path.join(BACKUPS, "*.tar.gz")))
    newest = max((os.path.getmtime(p) for p in kept), default=0)
    autos = [p for p in kept if os.path.basename(p).startswith("auto-")]
    daily = max((os.path.getmtime(p) for p in autos), default=0)
    dl = max((r.get("t", 0) for r in _tail() if r.get("action") == "backup" and r.get("what") == "download"), default=0)
    fresh = lambda t: t and now - t <= BACKUP_FRESH  # noqa: E731
    if fresh(dl):
        return _c("backup", "ok", "Settings backed up", f"Downloaded a copy {_ago(now - dl)}"
                  + (f"; last backup on the box {_ago(now - newest)}." if newest else "."), "#/backup")
    if fresh(newest) and dl:
        return _c("backup", "ok", "Settings backed up", f"Last backup on the box {_ago(now - newest)}; one downloaded "
                  f"{_ago(now - dl)}.", "#/backup")
    if fresh(newest):
        return _c("backup", "warn", "No backup off the box",
                  f"Last backup on the box {_ago(now - newest)}, but none downloaded. Download one before going live.",
                  "#/backup")
    why = (f" The last daily backup was {_ago(now - daily)}: the daily backup has stopped running (see Status)."
           if daily else "")
    return _c("backup", "warn", "No recent backup",
              "Download one on the Backup page (Download a backup)." + why, "#/backup")


def _hardware() -> dict:
    from .health import disks, problems, sensors, space
    ps = problems(sensors(), disks(), space())
    if not ps:
        return _c("hardware", "ok", "Hardware healthy", "Temperatures, fans and disks.", "#/status")
    worst = "bad" if any(p["level"] == "critical" for p in ps) else "warn"
    return _c("hardware", worst, ps[0]["title"], "; ".join(p["detail"] for p in ps[:3]), "#/status")


def _connection(mode: str) -> list[dict]:
    """Gateway on a stick, DNS server or watch only (Settings, Network): is that part working?"""
    from . import connection, health
    c = connection.get_connection("")
    st = c["dns"]["status"] or {}
    dns_ok = bool(st.get("listening")) and not st.get("error")
    dns_why = st.get("error") or "not answering yet (wsa-dns starts it within a few seconds)"
    link = "#/settings?tab=network"
    if mode == "dns":
        return [_c("connection", "ok" if dns_ok else "bad", "DNS server answering" if dns_ok else "DNS server not answering",
                   ("Devices that use this box as their DNS server are filtered by name. Your DHCP server hands out "
                    f"{c['address'] or 'this box'} as the DNS server.") if dns_ok else dns_why.capitalize() + ".", link)]
    if mode == "gateway":
        out = [_c("connection", "ok" if c["gateway_on"] else "bad",
                  "Forwarding as the gateway" if c["gateway_on"] else "Not forwarding",
                  "Devices that use this box as their gateway go through the filter." if c["gateway_on"] else
                  "Gateway on a stick is chosen but not on: save it again in Settings, Network, or see the admin log.", link),
               _c("dnsserver", "ok" if dns_ok else "bad", "DNS server answering" if dns_ok else "DNS server not answering",
                  "Devices get this box as their DNS server too, so it sees the names they look up." if dns_ok else
                  dns_why.capitalize() + ".", link),
               _c("bypass", "warn", "No fail-open as a gateway",
                  "If this box stops, devices that use it as their gateway lose the internet until it is back or the "
                  "DHCP server hands out the router again.", link)]
        return out
    port = c["watch"]["port"]
    p = next((x for x in health.ports() if x["name"] == port), None)
    if not p:
        return [_c("connection", "bad", "No mirror port", "Choose the port the switch's mirror port is plugged into.", link)]
    return [_c("connection", "ok" if p["link"] else "bad", "Reading copies on " + port if p["link"] else port + " has no link",
               "Watch only: nothing is blocked; what would be is logged as Would block." if p["link"] else
               "Check the cable to the switch's mirror (SPAN) port.", link)]


def checks(now: float | None = None) -> list[dict]:
    from . import bypass, connection, health, policy, status
    now = now or time.time()
    have = {x["category"]: x["updated"] for x in status.lists()}
    cfg, _ = policy._read()
    groups = cfg.get("group", [])
    blocked = set(groups[0].get("block_categories", [])) if groups else set()
    m = connection.mode()
    if m == "inline":
        net = [_bridge(status.bridge()), _orientation(health.orientation(now)), _path(health.path())]
        bp = [_bypass(bypass._state(), now)]
    else:
        net, bp = _connection(m), []
    return [*net, _services(status.services()), *bp, _security(have, blocked, now), _clock(), _backup(now), _hardware(),
            _mode(policy.mode())]


@router.get("")
def get_golive(user: str = Depends(current_user)):
    cs = checks()
    return {"ready": not any(c["state"] == "bad" for c in cs), "checks": cs, "time": int(time.time())}


WOULD = ("audit", "warn")  # would have been blocked (Audit only) or got the warning page (Warn)


def would_block(events: list, since: int, top: int = 10) -> list[dict]:
    """What blocking would stop, per policy group: the sites (most devices first), each with its category and how
    many devices and lookups. Threat categories are marked: those are not offered for allowing here."""
    groups: dict[str, dict] = {}
    for e in events:
        if e.t < since or e.action not in WOULD or e.kind not in ("dns", "conn"):
            continue
        g = groups.setdefault(e.group or "", {"group": e.group or "", "total": 0, "devices": set(), "sites": {}})
        g["total"] += 1
        g["devices"].add(e.client)
        s = g["sites"].setdefault(e.site, {"site": e.site, "category": e.category, "count": 0, "devices": set(), "last": 0})
        s["count"] += 1
        s["devices"].add(e.client)
        s["last"] = max(s["last"], e.t)
        if e.category and not s["category"]:
            s["category"] = e.category
    out = []
    for g in sorted(groups.values(), key=lambda g: -g["total"]):
        sites = sorted(g["sites"].values(), key=lambda s: (-len(s["devices"]), -s["count"], s["site"]))
        out.append({"group": g["group"], "total": g["total"], "devices": len(g["devices"]), "sites_total": len(sites),
                    "sites": [{**s, "devices": len(s["devices"]), "threat": s["category"] in SECURITY} for s in sites[:top]]})
    return out


@router.get("/would")
def get_would(hours: int = Query(24, ge=1, le=24 * 7), user: str = Depends(current_user)):
    from . import activity, policy
    return {"hours": hours, "mode": policy.mode(),
            "groups": would_block(activity.STORE.snapshot(), int(time.time()) - hours * 3600)}


class AllowIn(BaseModel):
    group: str = Field(min_length=1, max_length=100)
    site: str = Field(min_length=1, max_length=253)


@router.post("/allow")
def post_allow(body: AllowIn, user: str = Depends(admin_user)):
    """Always allow a site for one policy group, from the would-block list. Threat sites are refused here."""
    from fastapi import HTTPException
    from . import activity, policy
    if any(e.site == body.site and e.category in SECURITY for e in activity.STORE.snapshot()):
        raise HTTPException(409, "Malware and phishing sites are not allowed from here: add them on the Policy page if you are sure.")
    site = policy.allow_site(body.group, body.site, user)
    return {"ok": True, "site": site, "group": body.group}
