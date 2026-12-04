"""A fake machine for wsa-report (tests and the web UI's dev server): DMI strings, network ports, CPU, memory,
a systemctl and journalctl that print canned answers."""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "tools", "wsa-report")


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def box(tmp, dmi, nics, mem_gb=8, cpu_flags="fpu sse2"):
    """A fake machine under tmp. nics: (name, vendor, device, driver[, subsystem vendor, subsystem device])."""
    for k, v in dmi.items():
        write(f"{tmp}/dmi/{k}", v + "\n")
    write(f"{tmp}/dmi/product_serial", "SERIAL-DO-NOT-READ\n")
    write(f"{tmp}/dmi/board_serial", "BOARDSERIAL-DO-NOT-READ\n")
    for i, (n, ven, dev, drv, *sub) in enumerate(nics):
        sven, sdev = sub or (ven, "0000")
        d = f"{tmp}/pci/0000:0{i + 1}:00.0"
        write(f"{d}/vendor", f"0x{ven}\n")
        write(f"{d}/device", f"0x{dev}\n")
        write(f"{d}/subsystem_vendor", f"0x{sven}\n")
        write(f"{d}/subsystem_device", f"0x{sdev}\n")
        os.makedirs(f"{tmp}/drivers/{drv}", exist_ok=True)
        if not os.path.lexists(f"{d}/driver"):
            os.symlink(f"{tmp}/drivers/{drv}", f"{d}/driver")
        write(f"{tmp}/net/{n}/type", "1\n")
        write(f"{tmp}/net/{n}/operstate", "up\n")
        write(f"{tmp}/net/{n}/speed", "1000\n")
        write(f"{tmp}/net/{n}/address", f"00:1b:21:aa:bb:0{i}\n")
        os.symlink(d, f"{tmp}/net/{n}/device")
    write(f"{tmp}/cpuinfo", "processor\t: 0\nmodel name\t: Intel(R) Core(TM) i3-6100 CPU @ 3.70GHz\n"
                            f"flags\t\t: {cpu_flags}\nprocessor\t: 1\n")
    write(f"{tmp}/meminfo", f"MemTotal: {mem_gb * 1048576} kB\nMemAvailable: {mem_gb * 524288} kB\n")
    write(f"{tmp}/ioports", "0000-0cf7 : PCI Bus 0000:00\n  0378-037a : parport0\n")
    write(f"{tmp}/etc/bridge", "wan=enp2s0\nlan=enp3s0\nconfirmed=yes\n")
    write(f"{tmp}/etc/build", "branch=main\ninstalled=2026-12-03T08:00:00Z\ncommit=0123456789abcdef0123\n")
    write(f"{tmp}/etc/guard.toml", '[relay]\nkind = "none"\n\n[watchdog]\nkind = "none"\n')
    write(f"{tmp}/etc/filter.toml", 'audit = true\n[[group]]\nname = "Everyone"\nblock_categories = ["malware"]\n')
    write(f"{tmp}/bin/systemctl", "#!/bin/sh\ncase \"$1\" in is-active) for a in \"$@\"; do [ \"$a\" = is-active ] "
                                  "|| echo active; done;; is-enabled) for a in \"$@\"; do [ \"$a\" = is-enabled ] "
                                  "|| echo enabled; done;; esac\n")
    write(f"{tmp}/bin/journalctl",
          "#!/bin/sh\necho '2026-12-03T07:00:00 box wsa-dns[1]: upstream 10.1.2.3 timed out, client "
          "00:1B:21:AA:BB:CC'\necho '2026-12-03T07:01:00 box wsa-web[2]: smtp login failed password=hunter2 "
          "token: abc123def for admin@example.org'\necho '2026-12-03T07:02:00 box wsa-web[2]: header "
          "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload'\n")
    for b in ("systemctl", "journalctl"):
        os.chmod(f"{tmp}/bin/{b}", 0o755)


def env_for(tmp, platforms=None):
    env = {**os.environ, "WSA_DMI": f"{tmp}/dmi", "WSA_SYSFS": f"{tmp}/net", "WSA_BLOCKDEV": f"{tmp}/block",
           "WSA_WATCHDOG": f"{tmp}/wd", "WSA_CPUINFO": f"{tmp}/cpuinfo", "WSA_MEMINFO": f"{tmp}/meminfo",
           "WSA_IOPORTS": f"{tmp}/ioports", "WSA_ETC": f"{tmp}/etc", "WSA_LOG_DIR": f"{tmp}/logs",
           "WSA_LISTS_DIR": f"{tmp}/lists", "WSA_GUARD_STATE": f"{tmp}/guard.state",
           "WSA_SYSTEMCTL": f"{tmp}/bin/systemctl", "WSA_JOURNALCTL": f"{tmp}/bin/journalctl",
           "WSA_MGMT": "eno1", "WSA_REPORT_ANYUSER": "1"}
    if platforms:
        env["WSA_PLATFORMS"] = platforms
    return env


def report(tmp, *args, platforms=None):
    env = env_for(tmp, platforms)
    r = subprocess.run([sys.executable, "-I", TOOL, *args], capture_output=True, text=True, env=env, timeout=30)
    if r.returncode:
        print(r.stderr)
    return r.stdout


H110 = {"sys_vendor": "Micro-Star International Co., Ltd.", "product_name": "MS-7994", "board_vendor":
        "Micro-Star International Co., Ltd.", "board_name": "H110M ECO (MS-7994)", "board_version": "1.0",
        "bios_vendor": "American Megatrends Inc.", "bios_version": "1.20", "bios_date": "05/10/2017"}
APPLIANCE_NICS = [("eno1", "10ec", "8168", "r8169"), ("enp2s0", "8086", "1533", "igb"), ("enp3s0", "8086", "1533", "igb")]
