#!/usr/bin/env python3
"""wsa-system (the Settings page's root helper) in a fake root: files it writes, commands it would run."""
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


IFACES = """# This file describes the network interfaces available on your system
source /etc/network/interfaces.d/*

# The loopback network interface
auto lo
iface lo inet loopback

# The primary network interface
allow-hotplug ens33
iface ens33 inet dhcp
# This is an autoconfigured IPv6 interface
iface ens33 inet6 auto
"""
IP = {"-4 route show default": [{"dst": "default", "gateway": "192.168.137.2", "dev": "ens33"}],
      "-4 addr show dev ens33": [{"addr_info": [{"family": "inet", "local": "192.168.137.133", "prefixlen": 24}]}]}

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
            return None

    w("/etc/network/interfaces", IFACES)
    w("/etc/resolv.conf", "nameserver 192.168.137.2\n")
    w("/etc/wsa/filter.toml", 'block_ipv4 = "192.168.137.133"\n[[group]]\nname = "Everyone"\n')
    w("/etc/hostname", "cynthology-wsa\n")
    w("/etc/hosts", "127.0.0.1\tlocalhost\n127.0.1.1\tcynthology-wsa\n")
    w("/usr/share/zoneinfo/Europe/London", "TZif")
    w("/usr/lib/systemd/system/systemd-timesyncd.service", "")
    log = root + "/cmds"
    env = {**os.environ, "WSA_ROOT": root, "WSA_SYSTEM_FAKE": log, "WSA_SYSTEM_IP": json.dumps(IP)}

    def tool(*args):
        if os.path.exists(log):
            os.unlink(log)
        p = subprocess.run([sys.executable, "-I", TOOL, *args], env=env, capture_output=True, text=True)
        cmds = r("/cmds") or ""
        return p.returncode, p.stdout + p.stderr, cmds

    rc, out, cmds = tool("time", "--zone", "Europe/London", "--ntp", "10.0.0.1 pool.ntp.org")
    check("time zone and servers", rc == 0 and "timedatectl set-timezone Europe/London" in cmds
          and "NTP=10.0.0.1 pool.ntp.org" in (r("/etc/systemd/timesyncd.conf.d/wsa.conf") or "")
          and "restart systemd-timesyncd" in cmds, out + cmds)
    check("unknown zone refused", tool("time", "--zone", "Mars/Base")[0] == 2)
    check("path tricks refused", tool("time", "--zone", "../../etc/passwd")[0] == 2)
    check("bad server refused", tool("time", "--ntp", "bad server!")[0] == 2)
    rc, _, _ = tool("time", "--ntp-default")
    check("default servers: our file removed", rc == 0 and r("/etc/systemd/timesyncd.conf.d/wsa.conf") is None)

    rc, out, cmds = tool("hostname", "filter-1")
    check("host name and /etc/hosts", rc == 0 and "hostnamectl set-hostname filter-1" in cmds
          and "127.0.1.1\tfilter-1" in r("/etc/hosts") and "localhost" in r("/etc/hosts"), out)
    check("bad host name refused", tool("hostname", "-bad")[0] == 2 and tool("hostname", "a b")[0] == 2)

    w("/etc/resolv.conf", "domain corp.local\nnameserver 192.168.137.2\n")
    w("/etc/hostname", "filter-1\n")  # hostnamectl is faked
    rc, out, _ = tool("domain", "--name", "Example.com", "--search", "corp.local example.com")
    check("domain: full name in /etc/hosts", rc == 0 and "127.0.1.1\tfilter-1.example.com\tfilter-1" in r("/etc/hosts"), out + r("/etc/hosts"))
    check("domain: search domains before the DNS servers, old domain line gone",
          r("/etc/resolv.conf") == "search corp.local example.com\nnameserver 192.168.137.2\n", r("/etc/resolv.conf"))
    w("/etc/hostname", "filter-1\n")
    rc, _, _ = tool("hostname", "filter-2")
    check("host name change keeps the domain", rc == 0 and "127.0.1.1\tfilter-2.example.com\tfilter-2" in r("/etc/hosts"), r("/etc/hosts"))
    check("bad domain refused", tool("domain", "--name", "bad_domain..com")[0] == 2 and tool("domain", "--search", "-x.com")[0] == 2)
    w("/etc/hostname", "filter-2\n")
    rc, _, _ = tool("domain", "--name", "", "--search", "")
    check("domain cleared", rc == 0 and "127.0.1.1\tfilter-2\n" in r("/etc/hosts") and "search" not in r("/etc/resolv.conf"), r("/etc/hosts"))
    tool("domain", "--name", "example.com", "--search", "corp.local example.com")
    w("/etc/resolv.conf", "search corp.local example.com\nnameserver 192.168.137.2\n")

    check("gateway outside the network refused", tool("net-apply", "--mode", "static", "--address", "192.168.137.50/24",
                                                       "--gateway", "10.0.0.1")[0] == 2)
    check("network address refused", tool("net-apply", "--mode", "static", "--address", "192.168.137.0/24")[0] == 2)
    check("no size refused", tool("net-apply", "--mode", "static", "--address", "192.168.137.50")[0] == 2)
    rc, out, cmds = tool("net-apply", "--mode", "static", "--address", "192.168.137.50/24", "--gateway", "192.168.137.2",
                         "--dns", "192.168.137.2 1.1.1.1")
    ifc = r("/etc/network/interfaces")
    check("static: stanza replaced, the rest kept", rc == 0 and "iface ens33 inet static\n    address 192.168.137.50/24\n"
          "    gateway 192.168.137.2\n# This is an autoconfigured IPv6 interface\niface ens33 inet6 auto" in ifc
          and "allow-hotplug ens33" in ifc and "iface lo inet loopback" in ifc and "inet dhcp" not in ifc, out + (ifc or ""))
    check("static: DNS servers written, search domains kept", r("/etc/resolv.conf").endswith(
        "search corp.local example.com\nnameserver 192.168.137.2\nnameserver 1.1.1.1\n"), r("/etc/resolv.conf"))
    check("undo scheduled before the port restarts", cmds.index("--unit=wsa-net-revert") < cmds.index("ifup ens33"), cmds)
    check("DHCP to static: the port goes down and the DHCP client is released before the restart",
          cmds.index("ifdown --force ens33") < cmds.index("ifup ens33") and "dhcpcd --release ens33" in cmds
          and cmds.index("dhcpcd --release ens33") < cmds.index("ifup ens33"), cmds)
    check("block address follows (fake ip: the address asked for)", 'block_ipv4 = "192.168.137.50"' in r("/etc/wsa/filter.toml")
          and "reload-or-restart wsa-dns.service" in cmds, r("/etc/wsa/filter.toml"))
    pend = json.loads(r("/etc/wsa/network-pending.json"))
    check("waiting: before and after recorded", pend["before"]["address"] == "192.168.137.133/24" and pend["now"] == "192.168.137.50"
          and pend["block_ipv4"] == "192.168.137.133", pend)
    check("a second change waits for the first", tool("net-apply", "--mode", "dhcp")[0] == 2)

    rc, out, cmds = tool("net-revert")
    check("undo: everything back", rc == 0 and r("/etc/network/interfaces") == IFACES and
          r("/etc/resolv.conf") == "search corp.local example.com\nnameserver 192.168.137.2\n" and 'block_ipv4 = "192.168.137.133"' in r("/etc/wsa/filter.toml")
          and r("/etc/wsa/network-pending.json") is None and "ifup ens33" in cmds, out + cmds)

    rc, out, cmds = tool("net-apply", "--mode", "static", "--address", "192.168.137.60/24", "--gateway", "192.168.137.2")
    rc2, _, cmds2 = tool("net-keep")
    check("keep: undo cancelled, new settings stay", rc == 0 and rc2 == 0 and "stop wsa-net-revert.timer" in cmds2
          and r("/etc/wsa/network-pending.json") is None and "192.168.137.60/24" in r("/etc/network/interfaces"))
    check("nothing to keep", tool("net-keep")[0] == 2)
    rc, out, _ = tool("net-apply", "--mode", "dhcp")
    check("back to DHCP", rc == 0 and "iface ens33 inet dhcp\n# This" in r("/etc/network/interfaces"), out)
    tool("net-keep")

    w("/etc/network/interfaces", "auto ens33\niface ens33 inet static\n    address 192.168.137.70\n    netmask 255.255.255.0\n"
      "    gateway 192.168.137.2\n    dns-nameservers 192.168.137.2\n\nauto lo\niface lo inet loopback\n")
    rc, out, _ = tool("net-apply", "--mode", "dhcp")
    ifc = r("/etc/network/interfaces")
    check("installer's netmask form replaced whole", rc == 0 and "netmask" not in ifc and "dns-nameservers" not in ifc
          and "iface ens33 inet dhcp\n\nauto lo" in ifc, ifc)
    tool("net-keep")
    w("/etc/network/interfaces", "auto lo\niface lo inet loopback\n")
    rc, out, _ = tool("net-apply", "--mode", "dhcp")
    check("port managed by something else: left alone", rc == 2 and "managed by something else" in out, out)

    # the web interface's port
    w("/etc/wsa/web.env", "WSA_ASSISTANT=1\n")
    check("block page port refused", tool("web-port", "443")[0] == 2 and tool("web-port", "80")[0] == 2)
    check("low port refused", tool("web-port", "999")[0] == 2)
    check("same port refused", tool("web-port", "8443")[0] == 2)
    rc, out, cmds = tool("web-port", "9443")
    check("port on trial: undo first, then restart", rc == 0 and "WSA_WEB_PORT=9443" in r("/etc/wsa/web.env")
          and "WSA_ASSISTANT=1" in r("/etc/wsa/web.env") and cmds.index("--unit=wsa-web-revert") < cmds.index("restart wsa-web"), out + cmds)
    check("a second port change waits", tool("web-port", "9444")[0] == 2)
    rc, out, cmds = tool("web-revert")
    check("port undone", rc == 0 and "WSA_WEB_PORT=8443" in r("/etc/wsa/web.env") and r("/etc/wsa/web-pending.json") is None
          and "restart wsa-web.service" in cmds, out)
    tool("web-port", "9443")
    rc, _, cmds = tool("web-keep")
    check("port kept", rc == 0 and "WSA_WEB_PORT=9443" in r("/etc/wsa/web.env") and r("/etc/wsa/web-pending.json") is None)

    # port names tied to hardware addresses (a card fitted later renumbers the PCI buses)
    links = [{"ifname": "lo", "link_type": "loopback", "address": "00:00:00:00:00:00"},
             {"ifname": "enp2s0", "link_type": "ether", "address": "02:00:00:00:00:02"},
             {"ifname": "enp1s0f0", "link_type": "ether", "address": "02:00:00:00:00:10", "permaddr": "02:00:00:00:01:10"},
             {"ifname": "br0", "link_type": "ether", "address": "02:00:00:00:00:20"},
             {"ifname": "wlp4s0", "link_type": "ether", "address": "02:00:00:00:00:30"}]
    for n in ("enp2s0", "enp1s0f0", "br0", "wlp4s0"):
        os.makedirs(root + "/sys/class/net/" + n + ("" if n == "br0" else "/device"), exist_ok=True)
    os.makedirs(root + "/sys/class/net/br0/bridge", exist_ok=True)
    os.makedirs(root + "/sys/class/net/wlp4s0/wireless", exist_ok=True)
    env["WSA_SYSTEM_IP"] = json.dumps({**IP, "link show": links})
    rc, out, cmds = tool("pin-ports")
    lk = r("/etc/systemd/network/10-wsa-port-enp2s0.link") or ""
    check("ports pinned by hardware address", rc == 0 and json.loads(out)["pinned"] == ["enp2s0", "enp1s0f0"]
          and "PermanentMACAddress=02:00:00:00:00:02" in lk and "Name=enp2s0" in lk
          and "PermanentMACAddress=02:00:00:00:01:10" in (r("/etc/systemd/network/10-wsa-port-enp1s0f0.link") or "")
          and "update-initramfs -u" in cmds, out + cmds)
    check("no pin for a bridge or Wi-Fi", r("/etc/systemd/network/10-wsa-port-br0.link") is None
          and r("/etc/systemd/network/10-wsa-port-wlp4s0.link") is None)
    rc, out, cmds = tool("pin-ports")
    check("pinned once: nothing new, start-up image left alone", rc == 0 and json.loads(out)["pinned"] == []
          and "update-initramfs" not in cmds, out + cmds)
    # the onboard port renamed already (enp3s0): its address is kept, so it is not pinned again under the new name
    links[1]["ifname"] = "enp3s0"
    os.makedirs(root + "/sys/class/net/enp3s0/device", exist_ok=True)
    env["WSA_SYSTEM_IP"] = json.dumps({**IP, "link show": links})
    rc, out, _ = tool("pin-ports")
    check("a kept address is not pinned twice", rc == 0 and json.loads(out)["pinned"] == []
          and r("/etc/systemd/network/10-wsa-port-enp3s0.link") is None, out)

print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
