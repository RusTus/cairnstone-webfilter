#!/usr/bin/env python3
"""Hardware bypass card: offered on the recognised appliance (the fake report is an MSI H110 box), the test (bridge
needed, inline then released), the admin's answer, turning on (guard.toml's [relay], checked by wsa-guard, guard
restarted) and off. Against a running dev server (see tests/test_webui.sh). Usage: test_bypass.py URL TMP"""
import http.cookiejar
import json
import os
import sys
import time
import tomllib
import urllib.error
import urllib.request

base, tmp = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb.bypass import _relay_toml, with_relay  # noqa: E402

op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
fails = 0
CONF, LOG = os.path.join(tmp, "guard.toml"), os.path.join(tmp, "guard.log")


def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


# the [relay] section: replaced in place, comments and other tables kept
text = '# guard\ninterval_ms = 1000\n\n[relay]\nkind = "none"\n# a comment\n\n[watchdog]\nkind = "none"\n'
sec = _relay_toml({"kind": "parallel", "device": "/dev/parport0", "inline_byte": 0, "bypass_byte": 0, "feed_mask": 16})
new = with_relay(text, sec)
d = tomllib.loads(new)
check("relay section replaced", d["relay"] == {"kind": "parallel", "device": "/dev/parport0", "inline_byte": 0,
                                               "bypass_byte": 0, "feed_mask": 16} and d["watchdog"] == {"kind": "none"}
      and d["interval_ms"] == 1000 and new.count("[relay]") == 1, new)
check("relay section added when missing", tomllib.loads(with_relay("interval_ms = 1\n[watchdog]\nkind = \"none\"\n", sec))
      ["relay"]["feed_mask"] == 16)
for bad in ({"device": "/etc/passwd"}, {"feed_mask": 300}, {"inline_byte": "0\"\nx=1"}):
    try:
        _relay_toml({"kind": "parallel", **bad})
        check(f"refuses {bad}", False)
    except ValueError:
        check(f"refuses {bad}", True)

check("needs sign-in", call("GET", "/api/bypass")[0] == 401)
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, v = call("GET", "/api/bypass")
check("offered on the appliance, off", st == 200 and v["available"] and not v["enabled"] and v["relay"]["feed_mask"] == 16
      and "H110" in v["hardware"], v)
check("not turned on without a test", call("PUT", "/api/bypass", {"enabled": True})[0] == 409)
st, d = call("POST", "/api/bypass/test")
check("no test without the parallel port", st == 409 and "parallel port" in d["detail"] and not
      call("GET", "/api/bypass")[1]["parport"], (st, d))
with open(os.path.join(tmp, "ioports"), "w") as f:
    f.write("0000-0cf7 : PCI Bus 0000:00\n  0378-037a : parport0\n")
st, d = call("POST", "/api/bypass/test")
check("no test without the bridge", st == 409 and "bridge" in d["detail"], (st, d))
check("no answer before a test", call("POST", "/api/bypass/answer", {"worked": True})[0] == 409)

br = os.path.join(tmp, "sysnet", "br0")
os.makedirs(os.path.join(br, "bridge"), exist_ok=True)
os.makedirs(os.path.join(br, "brif"), exist_ok=True)
# As on the appliance before the test: the bridge is set up and switched on (up flag), but its ports have no link
# because the relays are on bypass. That must be enough to test.
with open(os.path.join(br, "operstate"), "w") as f:
    f.write("down\n")
with open(os.path.join(br, "flags"), "w") as f:
    f.write("0x1003\n")
check("bridge up without a link counts as set up", call("GET", "/api/bypass")[1]["bridge_up"])
st, v = call("POST", "/api/bypass/test")
check("test started: inline", st == 200 and v["test"]["phase"] == "inline", (st, v))
check("one test at a time", call("POST", "/api/bypass/test")[0] == 409)
check("Ports card knows a test is running", call("GET", "/api/health/ports")[1]["path"]["testing"] == "inline")
for _ in range(40):
    time.sleep(0.25)
    st, v = call("GET", "/api/bypass")
    if v["test"]["phase"] not in ("inline",):
        break
check("released after the test time", v["test"]["phase"] in ("releasing", "done"), v["test"])
lines = open(LOG).read().split()
check("the board was fed, then let go", "feed_mask=16" in lines and lines[-1] == "bypass", lines)
check("test config removed", not os.path.exists(os.path.join(tmp, "state", "guard-test.toml")))
if v["test"]["phase"] == "releasing":
    check("no answer while the relays are letting go", call("POST", "/api/bypass/answer", {"worked": True})[0] == 409)
for _ in range(40):
    if call("GET", "/api/bypass")[1]["test"]["phase"] == "done":
        break
    time.sleep(0.25)
st, v = call("POST", "/api/bypass/answer", {"worked": True})
check("answered: test passed", st == 200 and v["tested_ok"], v)

st, v = call("PUT", "/api/bypass", {"enabled": True})
c = tomllib.load(open(CONF, "rb"))
check("turned on: guard.toml relay", st == 200 and v["enabled"] and c["relay"]["kind"] == "parallel"
      and c["relay"]["feed_mask"] == 16 and c["check"], (st, c.get("relay")))
check("ppdev loaded at boot", "ppdev" in open(os.path.join(tmp, "modules-bypass.conf")).read())
check("guard restarted", "wsa-guard" in json.load(open(os.path.join(tmp, "systemctl.json"))).get("restarted", []))
check("no test while on", call("POST", "/api/bypass/test")[0] == 409)

st, v = call("PUT", "/api/bypass", {"enabled": False})
c = tomllib.load(open(CONF, "rb"))
check("turned off", st == 200 and not v["enabled"] and c["relay"] == {"kind": "none"} and c["check"], c)
check("ppdev no longer loaded at boot", not os.path.exists(os.path.join(tmp, "modules-bypass.conf")))
st, log = call("GET", "/api/adminlog")
check("in the admin log", any(x.get("action") == "hardware-bypass" for x in log.get("rows", [])))

# a Silicom bypass card: looked for only when asked, its controller asked its version (read only)
card = {"kind": "silicom", "pci": "0000:03:00.0", "family": "i82576"}
check("card relay section", tomllib.loads(_relay_toml(card))["relay"] == {"kind": "silicom", "pci": "0000:03:00.0",
                                                                          "family": "i82576"})
for bad in ({**card, "pci": "0000:03:00.1"}, {**card, "pci": "x\"\nkind=1"}, {**card, "family": "fiber"}):
    try:
        _relay_toml(bad)
        check(f"card refuses {bad}", False)
    except ValueError:
        check(f"card refuses {bad}", True)
st, v = call("POST", "/api/bypass/detect")
check("card found and answered", st == 200 and v["detected"]["model"] == "PEG2BPI6" and v["detected"]["answered"]
      and v["card"]["ports"] == ["enp3s0f0", "enp3s0f1"], (st, v))
check("the card was only asked, nothing switched", "silicom detect 0000:03:00.0 i82576" in open(LOG).read()
      and "inline" not in open(LOG).read().split("silicom detect")[-1])
check("the appliance's own relay board still comes first", call("GET", "/api/bypass")[1]["relay"]["kind"] == "parallel")
os.unlink(os.path.join(tmp, "state", "bypass-card.json"))

# a card that did not answer because the kernel keeps its registers for the driver: allow access (iomem=relaxed)
root = os.path.join(tmp, "root")
os.makedirs(os.path.join(root, "boot"), exist_ok=True)
os.makedirs(os.path.join(root, "proc"), exist_ok=True)
with open(os.path.join(root, "boot", "config-" + os.uname().release), "w") as f:
    f.write("CONFIG_STRICT_DEVMEM=y\nCONFIG_IO_STRICT_DEVMEM=y\n")
with open(os.path.join(root, "proc", "cmdline"), "w") as f:
    f.write("BOOT_IMAGE=/boot/vmlinuz root=UUID=x ro quiet\n")
with open(os.path.join(tmp, "state", "bypass-card.json"), "w") as f:
    json.dump({"kind": "silicom", "pci": "0000:03:00.0", "family": "i82576", "model": "PEG2BPI6", "answered": False,
               "error": "wsa-guard: Invalid argument (os error 22)"}, f)
a = call("GET", "/api/bypass")[1]["card_access"]
check("card blocked by the kernel: access offered", a == {"strict": True, "relaxed_now": False, "set": False}, a)
check("no restart while nothing waits", call("POST", "/api/bypass/restart")[0] == 409)
st, v = call("PUT", "/api/bypass/card-access", {"on": True})
grub = os.path.join(root, "etc", "default", "grub.d", "wsa-card-access.cfg")
check("allow access: boot option set, grub updated", st == 200 and v["card_access"]["set"]
      and "iomem=relaxed" in open(grub).read() and "update-grub" in open(os.path.join(tmp, "syscmds")).read(), (st, v))
st, v = call("POST", "/api/bypass/restart")
check("restart asked for", st == 200 and "systemctl reboot" in open(os.path.join(tmp, "syscmds")).read(), (st, v))
st, v = call("PUT", "/api/bypass/card-access", {"on": False})
check("take it back", st == 200 and not v["card_access"]["set"] and not os.path.exists(grub), (st, v))
with open(os.path.join(root, "proc", "cmdline"), "a") as f:
    f.write("iomem=relaxed\n")
check("after the restart: nothing more offered", call("GET", "/api/bypass")[1]["card_access"]["relaxed_now"])
os.unlink(os.path.join(tmp, "state", "bypass-card.json"))

# a test that did not work: cannot turn on
os.unlink(CONF + ".new") if os.path.exists(CONF + ".new") else None
st, v = call("POST", "/api/bypass/test")
for _ in range(40):
    time.sleep(0.25)
    if call("GET", "/api/bypass")[1]["test"]["phase"] == "done":
        break
call("POST", "/api/bypass/answer", {"worked": False})
check("network stopped: not turned on", call("PUT", "/api/bypass", {"enabled": True})[0] == 409)
time.sleep(1.2)
import shutil  # noqa: E402
shutil.rmtree(br)
# a 4-port card: two bypass pairs. The second is driven only when the second bridge pair runs over its ports.
from wsaweb.bypass import _second_pairs  # noqa: E402
two = {**card, "more_pairs": ["0000:03:00.2"]}
check("card relay section with a second pair", tomllib.loads(_relay_toml(two))["relay"]["more_pairs"] == ["0000:03:00.2"])
for bad in (["0000:03:00.3"], "0000:03:00.2", [1], ['0000:03:00.2"\nkind=1']):
    try:
        _relay_toml({**card, "more_pairs": bad})
        check(f"second pair refuses {bad!r}", False)
    except ValueError:
        check(f"second pair refuses {bad!r}", True)
open(LOG + ".four-port", "w").close()
st, v = call("POST", "/api/bypass/detect")
pairs = v.get("detected", {}).get("pairs", [])
check("4-port card: both pairs found and asked", st == 200 and [p["pci"] for p in pairs] == ["0000:03:00.0", "0000:03:00.2"]
      and all(p["answered"] for p in pairs) and "silicom detect 0000:03:00.2 i82576" in open(LOG).read(), (st, v))
os.unlink(LOG + ".four-port")
os.unlink(os.path.join(tmp, "state", "bypass-card.json"))
# nothing found: say which network controllers the box does see (a card not on the PCI bus at all)
pci = os.path.join(tmp, "pci")
for n, cls, ven in (("0000:02:00.0", "0x020000", "0x10ec"), ("0000:00:1f.0", "0x060100", "0x8086")):
    os.makedirs(os.path.join(pci, n))
    open(os.path.join(pci, n, "class"), "w").write(cls + "\n")
    open(os.path.join(pci, n, "vendor"), "w").write(ven + "\n")
open(LOG + ".no-card", "w").close()
st, nv = call("POST", "/api/bypass/detect")
check("no card: the network controllers seen are listed", st == 200 and nv["detected"] is None
      and nv["network_chips"] == [{"pci": "0000:02:00.0", "maker": "Realtek"}], (st, nv))
os.unlink(LOG + ".no-card")
found = {**card, "answered": True, "pairs": pairs}
bconf = os.path.join(tmp, "bridge-pairs")
os.environ["WSA_BRIDGE_CONF"] = bconf
with open(bconf, "w") as f:
    f.write("wan=enp3s0f0\nlan=enp3s0f1\n")
check("no second bridge pair: second card pair left alone", _second_pairs(found) == [])
with open(bconf, "w") as f:
    f.write("wan=enp3s0f0\nlan=enp3s0f1\nwan2=enp4s0\nlan2=enp5s0\n")
check("second bridge pair on other ports: left alone", _second_pairs(found) == [])
import wsaweb.status as _st  # noqa: E402
_st.SYS_NET = os.path.join(tmp, "sysnet2")
br1 = os.path.join(_st.SYS_NET, "br1")
os.makedirs(os.path.join(br1, "bridge"), exist_ok=True)
os.makedirs(os.path.join(br1, "brif"), exist_ok=True)
for n, v in (("operstate", "up"), ("flags", "0x1003")):
    with open(os.path.join(br1, n), "w") as f:
        f.write(v + "\n")
with open(bconf, "w") as f:
    f.write("wan=enp3s0f0\nlan=enp3s0f1\nwan2=enp3s0f3\nlan2=enp3s0f2\nconfirmed2=no\n")
check("second bridge pair not kept yet: left alone", _second_pairs(found) == [])
with open(bconf, "w") as f:
    f.write("wan=enp3s0f0\nlan=enp3s0f1\nwan2=enp3s0f3\nlan2=enp3s0f2\nconfirmed2=yes\n")
check("second bridge pair on the card: driven too", [p["pci"] for p in _second_pairs(found)] == ["0000:03:00.2"])
from wsaweb.bypass import with_pair2_check, PAIR2_CHECK  # noqa: E402
g = with_pair2_check(with_pair2_check(text, True), True)
d = tomllib.loads(g)
check("guard also checks br1 with two pairs (once)", g.count(PAIR2_CHECK) == 1 and
      [c["name"] for c in d.get("check", [])] == ["br1"] and d["watchdog"] == {"kind": "none"}, g)
check("br1 check taken out again", with_pair2_check(g, False).strip() == text.strip(), with_pair2_check(g, False))
with open(bconf, "w") as f:
    f.write("wan=enp3s0f0\nlan=enp3s0f1\nwan2=enp3s0f3\nlan2=enp3s0f2\nconfirmed2=yes\n")
check("a pair that did not answer is left alone",
      _second_pairs({**found, "pairs": [{**p, "answered": False} for p in pairs]}) == [])
shutil.rmtree(br1)
check("second bridge down: left alone", _second_pairs(found) == [])

# The test's config must go where wsa-web's sandbox lets it write (it failed with 500 on a real box).
import re as _re
unit = open(os.path.join(os.path.dirname(__file__), "..", "..", "systemd", "wsa-web.service")).read()
src = open(os.path.join(os.path.dirname(__file__), "..", "wsaweb", "bypass.py")).read()
default = _re.search(r'STATE_DIR = os.environ.get\("WSA_STATE_DIR", "([^"]+)"\)', src).group(1)
writable = ["/var/lib/" + _re.search(r"^StateDirectory=(\S+)", unit, _re.M).group(1)] + \
    [w.lstrip("-") for w in _re.search(r"^ReadWritePaths=(.*)$", unit, _re.M).group(1).split()]
check("test config path is writable in the sandbox", any(default == w or default.startswith(w + "/") for w in writable), default)
mods = _re.search(r'MODULES_LOAD = os.environ.get\("WSA_MODULES_LOAD", "([^"]+)"\)', src).group(1)
check("modules-load file writable in the sandbox", any(mods.startswith(w + "/") for w in writable), mods)

sys.exit(1 if fails else 0)

