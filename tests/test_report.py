#!/usr/bin/env python3
"""wsa-report on fake hardware: which platform it says it is, the notes it gives, and what it blanks."""
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from report_fixture import APPLIANCE_NICS, H110, box, report, write  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
fails = 0


def check(name, ok):
    global fails
    print(("ok   " if ok else "FAIL ") + name)
    fails += not ok


with tempfile.TemporaryDirectory() as tmp:
    box(tmp, H110, APPLIANCE_NICS)
    out = report(tmp)
    check("H110 board: appliance platform", "Appliance hardware: MSI H110 board platform" in out)
    check("says which models it was seen in", "seen in Barracuda 310 / 410 / 460 units" in out)
    check("revision from the board and network chips, whatever the processor",
          "Model and revision: 410, version 3 (310 and 460 units have the same hardware) (by its board and network chips)" in out
          and "model on the label" not in out)
    fp = re.search(r"Fingerprint: (hw-[0-9a-f]{10})", out)
    check("fingerprint shown", bool(fp))
    check("mentions the bypass hardware", "relay board on the parallel port" in out)
    check("parallel port seen (from /proc/ioports, nothing probed)", "Parallel port: yes" in out)
    check("ports with roles, drivers and chips",
          re.search(r"enp2s0\s+WAN\s+up\s+1000 Mb/s\s+igb\s+8086:1533", out) is not None
          and re.search(r"eno1\s+management", out) is not None)
    check("version with commit", "commit 0123456789ab" in out)
    check("mode audit", "Mode: Audit only" in out)
    check("bridge confirmed", "WAN enp2s0, LAN enp3s0, confirmed" in out)
    check("serial numbers never read", "DO-NOT-READ" not in out)
    check("no MAC address", not re.search(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", out))
    check("password, token, bearer and email hidden",
          all(x not in out for x in ("hunter2", "abc123def", "eyJhbG", "admin@example.org"))
          and "password=[hidden]" in out and "Bearer [hidden]" in out)
    check("IP addresses kept by default", "10.1.2.3" in out)
    check("--private hides them", "10.1.2.3" not in report(tmp, "--private") and "10.1.x.x" in report(tmp, "--private"))

    # Once the owner says which revision it is, the fingerprint is listed and the report names it.
    with open(os.path.join(HERE, "..", "tools", "hardware-platforms.json")) as f:
        pf = json.load(f)
    pf["platforms"][0]["revisions"] = [{"name": "Barracuda 410, revision 2", "fingerprints": [fp.group(1)]}]
    write(f"{tmp}/platforms.json", json.dumps(pf))
    out = report(tmp, platforms=f"{tmp}/platforms.json")
    check("known fingerprint: model and revision named", "Model and revision: Barracuda 410, revision 2" in out
          and "model on the label" not in out)

with tempfile.TemporaryDirectory() as tmp:
    box(tmp, H110, APPLIANCE_NICS[:2])
    out = report(tmp)
    check("same board, one I210 missing: says it differs", "Expected 2 x Intel I210 or 82574L ports" in out)

with tempfile.TemporaryDirectory() as tmp:
    # The 410 version 2 board, with a processor other than the one it came with: still named by its build.
    box(tmp, {"sys_vendor": "MSI", "product_name": "MS-7680", "board_vendor": "MSI", "board_name": "H61M-P25 (MS-7680)",
              "board_version": "5.0"}, [("enp1s0", "8086", "10d3", "e1000e", "8086", "0000"),
                                        ("enp2s0", "8086", "10d3", "e1000e", "8086", "0000"),
                                        ("enp3s0", "10ec", "8168", "r8169", "1462", "7680")])
    out = report(tmp)
    check("H61 board: appliance platform", "Appliance hardware: MSI H61 board platform" in out)
    check("upgraded CPU: revision still named", "Model and revision: 410, version 2 (with a different processor)" in out
          and "model on the label" not in out)

with tempfile.TemporaryDirectory() as tmp:
    # The same H61 board with a Silicom bypass card in place of its two 82574L ports: its relay board is in doubt.
    h61 = {"sys_vendor": "MSI", "product_name": "MS-7680", "board_vendor": "MSI", "board_name": "H61M-P25 (MS-7680)"}
    box(tmp, h61, [("enp1s0f0", "8086", "10c9", "igb", "1374", "0300"), ("enp1s0f1", "8086", "10c9", "igb", "1374", "0300"),
                   ("enp3s0", "10ec", "8168", "r8169", "1462", "7680")])
    hw = json.loads(report(tmp, "--hardware"))
    check("H61 with a card instead of its ports: relay board in doubt", hw["ports_as_expected"] is False
          and hw["relay"]["kind"] == "parallel")
    box(tmp, h61, [("enp1s0", "8086", "10d3", "e1000e"), ("enp2s0", "8086", "10d3", "e1000e")])
    check("H61 with its own ports: as expected", json.loads(report(tmp, "--hardware"))["ports_as_expected"] is True)

with tempfile.TemporaryDirectory() as tmp:
    # Some H110 units came with the older 82574L ports wired to the same relay board: still offered.
    box(tmp, {"sys_vendor": "MSI", "product_name": "MS-7994", "board_vendor": "MSI", "board_name": "H110M ECO (MS-7994)"},
        [("enp0s31f6", "8086", "15b8", "e1000e", "1462", "7994"), ("enp1s0", "8086", "10d3", "e1000e", "8086", "0000"),
         ("enp2s0", "8086", "10d3", "e1000e", "8086", "0000")])
    hw = json.loads(report(tmp, "--hardware"))
    check("H110 with 82574L ports: relay board offered", hw["ports_as_expected"] is True and hw["relay"]["kind"] == "parallel")

with tempfile.TemporaryDirectory() as tmp:
    box(tmp, {"sys_vendor": "Barracuda Networks", "product_name": "BYF-999", "board_vendor": "Other",
              "board_name": "X9000"}, APPLIANCE_NICS)
    check("unknown board, appliance maker: platform not known yet",
          "Appliance hardware: platform not known yet" in report(tmp))

with tempfile.TemporaryDirectory() as tmp:
    box(tmp, {"sys_vendor": "VMware, Inc.", "product_name": "VMware7,1", "board_name": "440BX Desktop Reference Platform"},
        [("ens33", "8086", "100f", "e1000"), ("ens34", "8086", "100f", "e1000"), ("ens35", "8086", "100f", "e1000")],
        cpu_flags="fpu hypervisor")
    check("VMware: virtual machine", "Virtual machine (VMware, Inc. VMware7,1)" in report(tmp))

with tempfile.TemporaryDirectory() as tmp:
    box(tmp, {"sys_vendor": "ASRock", "product_name": "To Be Filled By O.E.M.", "board_vendor": "ASRock",
              "board_name": "J4105-ITX"}, [("eno1", "10ec", "8168", "r8169"), ("enp2s0", "8086", "10d3", "e1000e"),
                                           ("enp3s0", "8086", "10d3", "e1000e")])
    out = report(tmp)
    check("own machine: generic", "Generic machine (not an appliance)" in out)
    check("generic: says there is no bypass hardware", "No bypass hardware is known" in out)
    check("generic with enough ports: no port warning", "wired port" not in out)

with tempfile.TemporaryDirectory() as tmp:
    box(tmp, {"sys_vendor": "Dell Inc.", "product_name": "OptiPlex 3040", "board_name": "0MGK50"},
        [("eno1", "10ec", "8168", "r8169"), ("enp2s0", "10ec", "8168", "r8169")], mem_gb=2)
    out = report(tmp)
    check("generic, 2 ports: asks for a third", "none left for managing the box" in out)
    check("generic, non-Intel driver noted", "Network drivers r8169" in out)
    check("generic, 2 GB: memory note", "4 GB or more recommended" in out)

print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
