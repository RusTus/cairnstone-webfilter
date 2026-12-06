#!/usr/bin/env python3
"""wsa-system net-check: a fixed-address management port that differs from its saved settings twice in a row is set up
again (fake root, fake `ip`, commands recorded instead of run)."""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "tools", "wsa-system")
fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


IFACES = "auto lo\niface lo inet loopback\n\nallow-hotplug eno1\niface eno1 inet static\n    address 192.0.2.38/24\n    gateway 192.0.2.1\n"
GOOD = {"-4 addr show dev eno1": [{"addr_info": [{"family": "inet", "local": "192.0.2.38", "prefixlen": 24}]}],
        "-4 route show dev eno1": [{"dst": "192.0.2.0/24", "protocol": "kernel"}, {"dst": "default", "gateway": "192.0.2.1"}],
        "-4 route show default": [{"dst": "default", "gateway": "192.0.2.1", "dev": "eno1"}]}
# what was left after a DHCP client let go of its lease: the address stays, its routes are gone
BROKEN = {**GOOD, "-4 route show dev eno1": [], "-4 route show default": []}
EXTRA = {**GOOD, "-4 addr show dev eno1": [{"addr_info": [{"family": "inet", "local": "192.0.2.38", "prefixlen": 24},
                                                        {"family": "inet", "local": "192.0.2.229", "prefixlen": 24}]}]}

with tempfile.TemporaryDirectory() as root:
    def w(path, text):
        os.makedirs(os.path.dirname(root + path), exist_ok=True)
        with open(root + path, "w") as f:
            f.write(text)

    def r(path):
        try:
            with open(root + path) as f:
                return f.read()
        except OSError:
            return ""

    w("/etc/network/interfaces", IFACES)
    w("/sys/class/net/eno1/carrier", "1\n")
    log = root + "/cmds"

    def run(ip, *args):
        if os.path.exists(log):
            os.unlink(log)
        env = {**os.environ, "WSA_ROOT": root, "WSA_SYSTEM_FAKE": log, "WSA_SYSTEM_IP": json.dumps(ip)}
        p = subprocess.run([sys.executable, "-I", TOOL, *(args or ["net-check"])], env=env, capture_output=True, text=True)
        try:
            out = json.loads(p.stdout or "{}")
        except ValueError:
            out = {"raw": p.stdout + p.stderr}
        return p.returncode, out, r("/cmds")

    rc, out, cmds = run(GOOD)
    check("settings match: nothing done", rc == 0 and out["state"] == "ok" and "ifup" not in cmds, (out, cmds))
    rc, out, cmds = run(BROKEN)
    check("routes gone, first check: only noted", out["state"] == "wrong" and "no route to 192.0.2.0/24" in out["problems"]["eno1"]
          and "no default route through 192.0.2.1" in out["problems"]["eno1"] and "ifup" not in cmds, (out, cmds))
    rc, out, cmds = run(BROKEN)
    check("second check in a row: port set up again", out["state"] == "repaired" and "ifdown --force eno1" in cmds
          and "dhcpcd --release eno1" in cmds and "ifup eno1" in cmds, (out, cmds))
    entry = json.loads(r("/var/log/wsa/admin.jsonl").splitlines()[-1])
    check("repair in the admin log", entry["what"] == "management port repaired" and entry["iface"] == "eno1", entry)
    rc, out, cmds = run(BROKEN)
    rc, out, cmds = run(BROKEN)
    check("no second repair within 10 minutes", out["state"] == "wrong" and "ifup" not in cmds, (out, cmds))
    run(GOOD)
    st = json.loads(r("/run/wsa-netcheck.json"))
    st["repaired"] -= 700
    w("/run/wsa-netcheck.json", json.dumps(st))
    run(EXTRA)
    rc, out, cmds = run(EXTRA)
    check("a stray second address is repaired too", out["state"] == "repaired" and "ifup eno1" in cmds, (out, cmds))
    st = json.loads(r("/run/wsa-netcheck.json"))
    st["repaired"] -= 700
    w("/run/wsa-netcheck.json", json.dumps(st))
    run(BROKEN)
    run(GOOD)
    rc, out, cmds = run(BROKEN)
    check("a good check in between starts the count again", out["state"] == "wrong" and "ifup" not in cmds, (out, cmds))
    run(GOOD)

    w("/sys/class/net/eno1/carrier", "0\n")
    run(BROKEN)
    rc, out, cmds = run(BROKEN)
    check("no link (cable out): left alone", out["state"] == "ok" and "ifup" not in cmds, (out, cmds))
    w("/sys/class/net/eno1/carrier", "1\n")

    w("/etc/wsa/network-pending.json", "{}")
    check("a change on trial: left alone", run(BROKEN)[1]["state"] == "trial")
    os.unlink(root + "/etc/wsa/network-pending.json")

    rc, _, _ = run(GOOD, "net-check-set", "off")
    check("switched off", rc == 0 and run(BROKEN)[1]["state"] == "off" and os.path.exists(root + "/etc/wsa/netcheck.off"))
    rc, _, _ = run(GOOD, "net-check-set", "on")
    check("switched on again", rc == 0 and not os.path.exists(root + "/etc/wsa/netcheck.off"))

    w("/etc/network/interfaces", "auto lo\niface lo inet loopback\n\nallow-hotplug eno1\niface eno1 inet dhcp\n")
    run(BROKEN)
    rc, out, cmds = run(BROKEN)
    check("DHCP ports are not checked", out["state"] == "ok" and "ifup" not in cmds, (out, cmds))

    # hardware watchdog (opt-in)
    rc, out, cmds = run(GOOD, "watchdog", "status")
    check("watchdog: off, none loaded", rc == 0 and out == {"on": False, "devices": [], "active": False, "secs": 60}, out)
    rc, out, cmds = run(GOOD, "watchdog", "on")
    check("watchdog: no hardware: refused, drivers tried, nothing written", rc == 2 and "modprobe wdat_wdt" in cmds
          and "modprobe sp5100_tco" in cmds and not os.path.exists(root + "/etc/systemd/system.conf.d/wsa-watchdog.conf"), (out, cmds))
    w("/sys/class/watchdog/watchdog0/identity", "iTCO_wdt\n")
    w("/sys/class/watchdog/watchdog0/state", "inactive\n")
    w("/sys/class/watchdog/watchdog0/timeout", "30\n")
    rc, out, cmds = run(GOOD, "watchdog", "on")
    conf = r("/etc/systemd/system.conf.d/wsa-watchdog.conf")
    check("watchdog: on with a loaded watchdog", rc == 0 and out["on"] and "RuntimeWatchdogSec=60s" in conf
          and "daemon-reexec" in cmds and "modprobe" not in cmds and not os.path.exists(root + "/etc/modules-load.d/wsa-watchdog.conf"),
          (out, cmds, conf))
    w("/sys/class/watchdog/watchdog0/state", "active\n")
    check("watchdog: running", run(GOOD, "watchdog", "status")[1]["active"] is True)
    rc, out, cmds = run(GOOD, "watchdog", "off")
    check("watchdog: off again", rc == 0 and not out["on"] and not os.path.exists(root + "/etc/systemd/system.conf.d/wsa-watchdog.conf")
          and "daemon-reexec" in cmds, (out, cmds))

    # gateway on a stick: the bridge's filter rules for the one port, the address rewrite, forwarding on
    os.environ["WSA_SYSFS"] = root + "/sys/class/net"
    with open(os.path.join(HERE, "..", "systemd", "wsa-dns.nft")) as f:
        w("/usr/local/lib/wsa/wsa-dns.nft", f.read())
    rc, out, cmds = run(GOOD, "gateway", "on")
    rules, sysctl = r("/etc/wsa/gateway.nft"), r("/etc/sysctl.d/91-wsa-gateway.conf")
    check("gateway: on", rc == 0 and out["on"] and "table inet wsa_gw" in rules and "wsa_dns" not in rules
          and 'iifname "eno1" udp sport 53 queue num 0 bypass' in rules and '"br0"' not in rules
          and 'iifname "eno1" oifname "eno1" masquerade' in rules and rules.rstrip().endswith("}")
          and "net.ipv4.ip_forward = 1" in sysctl and "net.ipv4.conf.eno1.send_redirects = 0" in sysctl
          and "nft -f " + root + "/etc/wsa/gateway.nft" in cmds and "enable -q wsa-gateway.service" in cmds, (rc, out, cmds, rules))
    # (only where the bridge's own rules parse here: they need the kernel's packet queue)
    can = os.geteuid() == 0 and subprocess.run(["which", "nft"], capture_output=True).returncode == 0 and subprocess.run(
        ["nft", "-c", "-f", root + "/usr/local/lib/wsa/wsa-dns.nft"], capture_output=True).returncode == 0
    nft = subprocess.run(["nft", "-c", "-f", root + "/etc/wsa/gateway.nft"], capture_output=True, text=True) if can else None
    check("gateway: rules parse (nft -c, where nft is here)", nft is None or nft.returncode == 0, nft and nft.stderr)
    rc, out, cmds = run(GOOD, "gateway", "off")
    check("gateway: off", rc == 0 and not out["on"] and not os.path.exists(root + "/etc/wsa/gateway.nft")
          and "nft delete table inet wsa_gw" in cmds and "net.ipv4.ip_forward=0" in cmds
          and "disable -q wsa-gateway.service" in cmds, (out, cmds))
    os.makedirs(root + "/sys/class/net/br0/bridge")
    rc, out, cmds = run(GOOD, "gateway", "on")
    check("gateway: refused while there is a bridge", rc == 2 and not os.path.exists(root + "/etc/wsa/gateway.nft"), (rc, out))

print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
