#!/bin/bash
# Cudabarra hardware survey - read-only.
#
# Boot the unit from a Debian 13 live USB (serial or VGA console), copy this script over, then run:
#   sudo bash survey.sh
# It writes survey-<model>-<date>.tar.gz in the current folder. Nothing on the unit's disks is changed.
#
# The archive contains the unit's serial numbers and MAC addresses. The repository is public: blank them
# before adding the survey to it (or send the archive privately instead).

set -u
[ "$(id -u)" = 0 ] || { echo "Run as root: sudo bash $0"; exit 1; }

# Tools a live image may lack. Installs only into the live session's RAM.
need=""
for p in pciutils:lspci dmidecode:dmidecode ethtool:ethtool usbutils:lsusb i2c-tools:i2cdetect \
         lm-sensors:sensors smartmontools:smartctl util-linux:lsblk; do
    command -v "${p#*:}" >/dev/null || need="$need ${p%%:*}"
done
if [ -n "$need" ]; then
    echo "Installing into the live session:$need"
    apt-get update -qq && apt-get install -y -qq $need >/dev/null || echo "(could not install some tools - continuing)"
fi

model=$(dmidecode -s system-product-name 2>/dev/null | tr -c 'A-Za-z0-9.-' '_' | sed 's/_*$//')
out="survey-${model:-unknown}-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
run() {  # run <file> <command...>
    local f="$out/$1"; shift
    { echo "\$ $*"; "$@"; } >"$f" 2>&1 || true
}

echo "Collecting into $out/ ..."
run system.txt         dmidecode
run cpu.txt            cat /proc/cpuinfo
run memory.txt         free -m
run lspci.txt          lspci -nnvvk
run lspci-tree.txt     lspci -tv
run lsusb.txt          lsusb -v
run lsblk.txt          lsblk -o NAME,SIZE,MODEL,SERIAL,TRAN,ROTA,TYPE,FSTYPE,LABEL
run kernel.txt         uname -a
run modules.txt        lsmod
run dmesg.txt          dmesg
run ip-link.txt        ip -d link
run acpi-tables.txt    ls -l /sys/firmware/acpi/tables
run gpio.txt           cat /sys/kernel/debug/gpio
run ioports.txt        cat /proc/ioports
run watchdog.txt       sh -c 'ls -l /dev/watchdog* /sys/class/watchdog/ 2>&1; for w in /sys/class/watchdog/*; do echo "== $w"; grep -H . $w/identity $w/timeout $w/state 2>/dev/null; done'
run sensors.txt        sensors
run i2c-buses.txt      i2cdetect -l
run superio.txt        sh -c 'modprobe -q it87 ; modprobe -q nct6775 ; modprobe -q f71882fg ; modprobe -q w83627hf ; sensors -u 2>&1 | head -40; dmesg | grep -iE "it87|nct67|f718|w836|superio" '

# Every network port: driver, firmware, link, MAC, and bus address (to map front-panel labels to names).
for path in /sys/class/net/*; do
    nic=${path##*/}
    [ "$nic" = lo ] && continue
    run "nic-$nic.txt" sh -c "ethtool -i $nic; echo; ethtool $nic; echo; ethtool -P $nic; echo; readlink -f /sys/class/net/$nic/device"
done

# Disk health and model (to decide whether to replace it).
for d in $(lsblk -dno NAME,TYPE | awk '$2=="disk"{print $1}'); do
    run "smart-$d.txt" smartctl -a "/dev/$d"
done

# Anything that hints at the bypass (fail-open) hardware.
grep -iE "bypass|wdt|watchdog|silicom|portwell|lanner|caswell|i2c|smbus|gpio|relay" \
    "$out"/dmesg.txt "$out"/lspci.txt "$out"/modules.txt >"$out/bypass-hints.txt" 2>/dev/null

cat >"$out/NOTES.txt" <<'EOF'
Fill in by hand:
- Model on the label (310 / 410 / 610 / ...):
- Front/back port labels, left to right (WAN, LAN, MGMT, ...):
- Which interface name each port is: plug a cable into one port at a time and run `ip -br link`
    port label -> interface (e.g. WAN -> enp2s0):
- Any add-in network card? Brand/markings (photograph it):
- With power OFF, do the WAN and LAN ports pass traffic to each other? (laptop on each side, ping) yes/no:
- Serial console works? Speed (usually 9600 or 115200):
- BIOS password present? Cleared how?
EOF

tar czf "$out.tar.gz" "$out" && rm -rf "$out"
echo
echo "Done: $(pwd)/$out.tar.gz"
echo "Extract it and fill in NOTES.txt by hand. Blank serial numbers and MAC addresses before adding it to the
(public) repo under hardware/surveys/."
