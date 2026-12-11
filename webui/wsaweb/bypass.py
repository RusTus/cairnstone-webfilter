"""Hardware bypass: turning on the relay board of a recognised appliance (opt-in).

Nothing here runs unless an administrator asks. The page only offers it when wsa-report recognises the hardware
as a platform with a known relay board (tools/hardware-platforms.json, "relay"). Turning it on takes two steps:

1. Test: the relays are put inline for TEST_SECS (wsa-guard set inline, with a config for the platform's board),
   then released. The bridge must be up, or the network would stop while inline. The admin then says whether the
   network kept working.
2. Turn on: only after a test that worked. Writes the platform's [relay] section into guard.toml (checked by
   wsa-guard first) and restarts the guard, which from then on puts the box inline only while the filter is healthy.

Turning off writes kind = "none" back; the relays drop to bypass.
"""
import json
import os
import re
import shlex
import signal
import subprocess
import threading
import time
import tomllib

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .auth import admin_user, current_user

GUARD_CONF = os.environ.get("WSA_GUARD_CONF", "/etc/wsa/guard.toml")
GUARD_BIN = shlex.split(os.environ.get("WSA_GUARD_BIN", "/usr/local/sbin/wsa-guard"))
SYSTEMCTL = os.environ.get("WSA_SYSTEMCTL", "systemctl").split()
MODPROBE = shlex.split(os.environ.get("WSA_MODPROBE", "modprobe ppdev"))
MODULES_LOAD = os.environ.get("WSA_MODULES_LOAD", "/etc/modules-load.d/wsa-bypass.conf")
STATE_DIR = os.environ.get("WSA_STATE_DIR", "/var/lib/wsa/web")   # writable inside wsa-web's sandbox
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
IOPORTS = os.environ.get("WSA_IOPORTS", "/proc/ioports")
PCI_DIR = os.environ.get("WSA_PCI_DIR", "/sys/bus/pci/devices")
TEST_SECS = int(os.environ.get("WSA_BYPASS_TEST_SECS", "20"))
RELEASE_SECS = int(os.environ.get("WSA_BYPASS_RELEASE_SECS", "8"))   # the board lets go about 6 s after feeding stops
OK_FOR = 3600           # a test that worked allows turning on for this long

router = APIRouter(prefix="/api/bypass")
_lock = threading.Lock()
_test: dict = {"phase": "idle"}     # idle | inline | releasing | done | failed
_proc: subprocess.Popen | None = None


CARD_FILE = os.path.join(STATE_DIR, "bypass-card.json")   # what Detect found (Settings, Hardware bypass card)
PCI = re.compile(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[02]")   # a bypass pair: the first port (function 0 or 2)


def _relay_toml(relay: dict) -> str:
    """The [relay] section for a platform's board or a detected card. Only known keys, with checked values."""
    if relay.get("kind") == "silicom":
        pci, fam = relay.get("pci"), relay.get("family")
        more = relay.get("more_pairs") or []
        if not isinstance(more, list) or any(not isinstance(x, str) for x in more):
            raise ValueError("bad second pair")
        for x in [pci, *more]:
            if not isinstance(x, str) or not PCI.fullmatch(x):
                raise ValueError("bad card address")
        if fam not in ("i82576", "i350"):
            raise ValueError("bad card family")
        extra = ("more_pairs = [" + ", ".join(f'"{x}"' for x in more) + "]\n") if more else ""
        return f'[relay]\nkind = "silicom"\npci = "{pci}"\nfamily = "{fam}"\n{extra}'
    lines = ["[relay]", 'kind = "parallel"']
    dev = relay.get("device", "/dev/parport0")
    if not isinstance(dev, str) or not re.fullmatch(r"/dev/parport\d", dev):
        raise ValueError("bad relay device")
    lines.append(f'device = "{dev}"')
    for k in ("inline_byte", "bypass_byte", "feed_mask"):
        v = relay.get(k, 0)
        if not isinstance(v, int) or not 0 <= v <= 255:
            raise ValueError(f"bad relay {k}")
        lines.append(f"{k} = 0x{v:02x}")
    return "\n".join(lines) + "\n"


def _card() -> dict | None:
    """The bypass card Detect found and its controller answered (saved), if any."""
    try:
        with open(CARD_FILE) as f:
            c = json.load(f)
        if isinstance(c, dict) and c.get("kind") == "silicom" and c.get("answered"):
            c["more_pairs"] = [p["pci"] for p in _second_pairs(c)]
            _relay_toml(c)
            return c
    except (OSError, ValueError):
        pass
    return None


def _second_pairs(card: dict) -> list[dict]:
    """The card's other bypass pairs that the second bridge pair runs over (so the guard drives them too). A pair
    whose ports are not bridged is left alone: put inline, its two ports would just be cut apart."""
    from .status import bridge
    b2 = bridge(2)
    if not (b2.get("up") and b2.get("confirmed")):
        return []    # not set up, or not kept yet (removed again 2 minutes after it was set up)
    want = {b2.get("wan"), b2.get("lan")}
    out = []
    for p in card.get("pairs") or []:
        if (isinstance(p, dict) and p.get("answered") and p.get("pci") != card.get("pci")
                and isinstance(p.get("pci"), str) and PCI.fullmatch(p["pci"]) and set(p.get("ports") or []) == want
                and None not in want):
            out.append(p)
    return out


def suggested() -> tuple[dict | None, str]:
    """The relay board this hardware has (from the platform list, or a bypass card Detect found), and the
    hardware's short name."""
    from .status import hardware
    hw = hardware()
    name = hw.get("short") or hw.get("kind") or ""
    r = hw.get("relay")
    # the board's own relay board, unless its usual ports are missing (a bypass card fitted in their place, say)
    if isinstance(r, dict) and r.get("kind") == "parallel" and hw.get("ports_as_expected") is not False:
        try:
            _relay_toml(r)
            return r, name
        except ValueError:
            pass
    c = _card()
    if c:
        return c, f"Silicom {c.get('model', '')}".strip()
    return None, name


def _board_relay_doubt(relay: dict | None) -> bool:
    """This board usually has a relay board, but not its usual network ports (so maybe not the relay board either)."""
    from .status import hardware
    hw = hardware()
    return relay is None and isinstance(hw.get("relay"), dict) and hw.get("ports_as_expected") is False


def _read_conf() -> str:
    try:
        with open(GUARD_CONF) as f:
            return f.read()
    except OSError:
        return ""


def configured() -> str:
    """The relay kind in guard.toml ("none" if missing or unreadable)."""
    try:
        return str(tomllib.loads(_read_conf()).get("relay", {}).get("kind", "none"))
    except tomllib.TOMLDecodeError:
        return "none"


def configured_pairs() -> int:
    """How many bypass pairs the guard drives now (a card's more_pairs count too)."""
    try:
        r = tomllib.loads(_read_conf()).get("relay", {})
    except tomllib.TOMLDecodeError:
        return 0
    return 0 if r.get("kind", "none") == "none" else 1 + len(r.get("more_pairs") or [])


# With a second pair, the guard checks its bridge too: if br1 goes away, both pairs drop to bypass (fail-open)
# instead of the second segment being cut off by relays kept inline.
PAIR2_CHECK = ('# the second pair\'s bridge (written by the web interface with the second bypass pair)\n'
               '[[check]]\nkind = "interface_up"\nname = "br1"\n')


def with_pair2_check(text: str, on: bool) -> str:
    text = text.replace("\n" + PAIR2_CHECK, "").replace(PAIR2_CHECK, "")
    return text.rstrip("\n") + "\n\n" + PAIR2_CHECK if on else text


def with_relay(text: str, section: str) -> str:
    """guard.toml with its [relay] table replaced by `section` (added before the first table if missing)."""
    pat = re.compile(r"^\[relay\][ \t]*\n(?:(?!\[).*(?:\n|$))*", re.M)
    if pat.search(text):
        return pat.sub(lambda _: section + "\n", text, count=1)
    m = re.search(r"^\[", text, re.M)
    at = m.start() if m else len(text)
    return text[:at] + section + "\n" + text[at:]


def _check(path: str) -> str | None:
    """None if wsa-guard accepts the config, else its complaint."""
    try:
        r = subprocess.run([*GUARD_BIN, "--config", path, "check"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return str(e)
    out = r.stdout + r.stderr
    return None if "config OK" in out else (out.strip() or "wsa-guard refused the config")


def _ctl(*args: str) -> None:
    try:
        subprocess.run([*SYSTEMCTL, *args], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _modprobe() -> None:
    try:
        subprocess.run(MODPROBE, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _audit(user: str, what: dict) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": "hardware-bypass", **what}) + "\n")
    except OSError:
        pass


def parport() -> bool:
    """The parallel port the relay board hangs off is there (switched on in the BIOS). Read-only."""
    try:
        with open(IOPORTS) as f:
            return bool(re.search(r"^\s*0378-|parport", f.read(), re.M))
    except OSError:
        return False


def _bridge_up() -> bool:
    from .status import bridge
    return bool(bridge().get("up"))


def _run_test(cfg: str) -> None:
    """Inline for TEST_SECS, then released. Runs in a thread."""
    global _proc
    err = ""
    try:
        p = subprocess.Popen([*GUARD_BIN, "--config", cfg, "set", "inline"], stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        with _lock:
            _proc = p
        try:
            p.wait(timeout=TEST_SECS)
            err = (p.stderr.read() if p.stderr else "").strip() or "wsa-guard stopped early"
        except subprocess.TimeoutExpired:
            p.send_signal(signal.SIGINT)        # it switches to bypass and stops feeding
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
    except OSError as e:
        err = str(e)
    finally:
        try:
            os.unlink(cfg)
        except OSError:
            pass
    with _lock:
        _proc = None
        if err:
            _test.update(phase="failed", error=err[-300:])
            return
        _test.update(phase="releasing", released=int(time.time()))
    # Wait until the relays have really let go (the bridge ports lose their link), then a little longer for the
    # devices on each side to renegotiate over the bypass; at most a few times the expected release time.
    from .status import bridge
    with _lock:
        two = bool(_test.get("more_pairs"))
    t0 = time.time()
    while time.time() - t0 < RELEASE_SECS * 3 and (bridge().get("link") or (two and bridge(2).get("link"))):
        time.sleep(0.5)
    time.sleep(RELEASE_SECS / 2 if time.time() - t0 < RELEASE_SECS * 3 else 0)
    with _lock:
        if _test.get("phase") == "releasing":
            _test["phase"] = "done"


def _state() -> dict:
    relay, hw = suggested()
    now = int(time.time())
    with _lock:
        t = dict(_test)
    if t.get("phase") == "inline":
        t["left"] = max(0, t["started"] + TEST_SECS - now)
        if now > t["started"] + TEST_SECS + 30:
            with _lock:
                if _test.get("phase") == "inline" and _proc is None:
                    _test.update(phase="failed", error="The test did not finish.")
            t = dict(_test)
    # a test counts for the same pairs only (a second pair set up after the test needs a new test)
    worked = (t.get("worked") is True and now - t.get("answered", 0) < OK_FOR
              and t.get("more_pairs", []) == (relay or {}).get("more_pairs", []))
    card = None
    try:
        with open(CARD_FILE) as f:
            card = json.load(f)
    except (OSError, ValueError):
        pass
    access = None
    if isinstance(card, dict) and not card.get("answered"):
        try:
            from .settings import system
            access = system().card_access_status()
        except Exception:   # noqa: BLE001 - only a hint for the page
            access = None
    return {"available": relay is not None, "hardware": hw, "relay": relay, "enabled": configured() != "none", "card": card,
            "card_access": access,
            "configured": configured(), "board_relay_doubt": _board_relay_doubt(relay), "bridge_up": _bridge_up(), "parport": parport(), "test": t, "test_secs": TEST_SECS,
            "tested_ok": worked, "configured_pairs": configured_pairs(),
            # bypass pairs the guard drives: 2 when a 4-port card's second pair carries the second bridge pair
            "pairs": 1 + len((relay or {}).get("more_pairs") or []) if (relay or {}).get("kind") == "silicom" else None}


@router.get("")
def get_bypass(user: str = Depends(current_user)):
    return _state()


@router.post("/test")
def start_test(user: str = Depends(admin_user)):
    relay, _ = suggested()
    if relay is None:
        raise HTTPException(409, "No known bypass relay board on this hardware.")
    if configured() != "none":
        raise HTTPException(409, "Hardware bypass is already on.")
    if relay.get("kind") == "parallel" and not parport():
        raise HTTPException(409, "No parallel port found: switch it on in the BIOS (the relay board is wired to it).")
    if not _bridge_up():
        raise HTTPException(409, "Set up the bridge first: during the test the network runs through this box.")
    _card_ports_in_bridge(relay)
    with _lock:
        if _test.get("phase") in ("inline", "releasing"):
            raise HTTPException(409, "A test is already running.")
        _test.clear()
        _test.update(phase="inline", started=int(time.time()), by=user, more_pairs=relay.get("more_pairs", []))
    try:
        if relay.get("kind") == "parallel":
            _modprobe()
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
        cfg = os.path.join(STATE_DIR, "guard-test.toml")
        with open(cfg, "w") as f:
            f.write(_relay_toml(relay) + '\n[[check]]\nkind = "interface_up"\nname = "br0"\n' +
                    ("\n" + PAIR2_CHECK if relay.get("more_pairs") else ""))
        threading.Thread(target=_run_test, args=(cfg,), daemon=True).start()
    except (OSError, ValueError, RuntimeError) as e:
        # Never leave the card stuck on "Testing": the relays were not touched.
        with _lock:
            _test.update(phase="failed", error=f"Could not start the test: {e}"[-300:])
        _audit(user, {"test": "could not start"})
        return _state()
    _audit(user, {"test": "started"})
    return _state()


def _card_ports_in_bridge(relay: dict) -> None:
    """A bypass card only helps when the bridge runs over its two ports: its relays join exactly those."""
    if relay.get("kind") != "silicom":
        return
    from .status import bridge
    br = bridge()
    ports = set(relay.get("ports") or [])
    if {br.get("wan"), br.get("lan")} != ports:
        raise HTTPException(409, "The bridge must use the card's two ports (" + " and ".join(sorted(p for p in ports if p)) +
                            "): its relays join exactly those two. Set the bridge up on them first (Status page).")


def _guard(*args: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run([*GUARD_BIN, *args], capture_output=True, text=True, timeout=timeout)


@router.post("/detect")
def detect(user: str = Depends(admin_user)):
    """Look for a Silicom bypass card (only when asked: it talks to the card's controller, reading only)."""
    if configured() != "none":
        raise HTTPException(409, "Hardware bypass is on: turn it off before looking for another card.")
    try:
        cards = json.loads(_guard("silicom", "list").stdout or "[]")
    except (OSError, subprocess.TimeoutExpired, ValueError) as e:
        raise HTTPException(500, f"Could not look for cards: {e}")
    found, tried = None, []
    for c in cards if isinstance(cards, list) else []:
        if not isinstance(c, dict):
            continue
        c = {"kind": "silicom", **{k: c.get(k) for k in ("pci", "family", "model", "ports")}}
        try:
            _relay_toml(c)
            r = _guard("silicom", "detect", c["pci"], c["family"])
        except (ValueError, OSError, subprocess.TimeoutExpired) as e:
            c.update(answered=False, error=str(e)[-200:])
        else:
            if r.returncode == 0:
                try:
                    c.update(answered=True, card=json.loads(r.stdout))
                except ValueError:
                    c.update(answered=False, error="unexpected answer from wsa-guard")
            else:
                c.update(answered=False, error=(r.stderr or r.stdout).strip()[-200:] or "no answer")
        tried.append(c)
        if found is None or (c.get("answered") and not found.get("answered")):
            found = c
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    if found:
        # every pair of the same kind (a 4-port card has two): which one the second bridge pair uses is worked out
        # when the guard's settings are written
        found = {**found, "pairs": [{k: c.get(k) for k in ("pci", "ports", "answered")} for c in tried
                                    if c.get("family") == found.get("family")]}
        found["t"] = int(time.time())
        with open(CARD_FILE, "w") as f:
            json.dump(found, f)
    else:
        try:
            os.unlink(CARD_FILE)
        except OSError:
            pass
    _audit(user, {"detect": found.get("model") if found else "none",
                  **({"answered": found.get("answered")} if found else {})})
    return {**_state(), "detected": found, "searched": True, **({} if found else {"network_chips": network_chips()})}


VENDORS = {"8086": "Intel", "10ec": "Realtek", "14e4": "Broadcom", "1af4": "Virtio (virtual)", "15ad": "VMware (virtual)",
           "1969": "Qualcomm Atheros", "11ab": "Marvell", "10b7": "3Com", "1fc9": "Tehuti", "15b3": "Mellanox",
           "1d6a": "Aquantia", "1022": "AMD", "10de": "NVIDIA"}


def network_chips() -> list[dict]:
    """The Ethernet controllers on the PCI bus, by maker: when no card is found, whether the box sees it at all."""
    out = []
    try:
        names = sorted(os.listdir(PCI_DIR))
    except OSError:
        return out
    for n in names:
        try:
            with open(os.path.join(PCI_DIR, n, "class")) as f:
                if not f.read().strip().startswith("0x0200"):
                    continue
            with open(os.path.join(PCI_DIR, n, "vendor")) as f:
                v = f.read().strip().lower().removeprefix("0x")
        except OSError:
            continue
        out.append({"pci": n, "maker": VENDORS.get(v, "vendor " + v)})
    return out


class Access(BaseModel):
    on: bool


@router.put("/card-access")
def put_card_access(body: Access, user: str = Depends(admin_user)):
    """Let the guard reach the card's controls beside its network driver (iomem=relaxed, after a restart)."""
    from .settings import helper
    out = json.loads(helper("card-access", "on" if body.on else "off") or "{}")
    _audit(user, {"card_access": body.on})
    return {**_state(), "card_access": out or None}


@router.post("/restart")
def restart(user: str = Depends(admin_user)):
    """Restart the box (offered once card access is set and waiting for a restart)."""
    from .settings import helper, system
    st = system().card_access_status()
    if not (st.get("set") and not st.get("relaxed_now")):
        raise HTTPException(409, "Nothing is waiting for a restart.")
    _audit(user, {"restart": "card access"})
    helper("card-access", "restart")
    return {"ok": True}


class Answer(BaseModel):
    worked: bool


@router.post("/answer")
def answer(body: Answer, user: str = Depends(admin_user)):
    with _lock:
        if _test.get("phase") != "done":
            raise HTTPException(409, "Run the test first, and wait until the relays have let go.")
        _test.update(worked=body.worked, answered=int(time.time()))
    _audit(user, {"test": "worked" if body.worked else "did not work"})
    return _state()


class Settings(BaseModel):
    enabled: bool


@router.put("")
def put_bypass(body: Settings, user: str = Depends(admin_user)):
    if body.enabled:
        relay, _ = suggested()
        if relay is None:
            raise HTTPException(409, "No known bypass relay board on this hardware.")
        if not _state()["tested_ok"]:
            raise HTTPException(409, "Run the test first, and confirm the network kept working.")
        _card_ports_in_bridge(relay)
        section = _relay_toml(relay)
    else:
        section = '[relay]\nkind = "none"\n'
    new = with_pair2_check(with_relay(_read_conf(), section), body.enabled and bool(relay.get("more_pairs")))
    tmp = GUARD_CONF + ".new"
    with open(tmp, "w") as f:
        f.write(new)
    os.chmod(tmp, 0o644)
    bad = _check(tmp)
    if bad:
        os.unlink(tmp)
        raise HTTPException(422, f"wsa-guard refused the new config: {bad[-300:]}")
    parallel = body.enabled and relay.get("kind") == "parallel"
    if parallel:
        _modprobe()
        try:
            with open(MODULES_LOAD, "w") as f:
                f.write("# hardware bypass: the relay board on the parallel port (turned on in the web interface)\nppdev\n")
        except OSError:
            pass
    elif os.path.exists(MODULES_LOAD):
        try:
            os.unlink(MODULES_LOAD)
        except OSError:
            pass
    os.replace(tmp, GUARD_CONF)
    _ctl("restart", "wsa-guard")
    _audit(user, {"enabled": body.enabled})
    return _state()
