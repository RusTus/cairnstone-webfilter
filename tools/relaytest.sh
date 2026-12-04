#!/bin/bash
# Relay board test for appliances whose bypass relays hang off the parallel port (MSI H110 platform).
# Manual and opt-in: run it yourself, with the bridge NOT set up and a test device pinging across WAN-LAN.
# Without a bridge the box forwards nothing, so "inline" shows as the ping stopping; every step ends by
# putting the pins back. Pulling the power always returns the relays to bypass (WAN-LAN joined).
#
#   sudo bash relaytest.sh            (writes relaytest-<date>.log next to it)
#
# For each step it asks what you heard and saw: c = click, s = ping stopped, b = ping came back, n = nothing.
set -u
[ "$(id -u)" = 0 ] || { echo "Run as root: sudo bash $0"; exit 1; }
[ -e /dev/port ] || { echo "/dev/port is missing"; exit 1; }
BASE=0x378
log="relaytest-$(date +%Y%m%d-%H%M%S).log"

rd() { dd if=/dev/port bs=1 skip=$(($1)) count=1 2>/dev/null | od -An -tx1 | tr -d ' '; }
wr() { printf "\\$(printf '%03o' $(($2)))" | dd of=/dev/port bs=1 seek=$(($1)) count=1 2>/dev/null; }
note() { echo "$*" | tee -a "$log"; }
ask() {
    local a
    read -r -p "   What happened? (c click, s ping stopped, b ping came back, n nothing; several allowed, e.g. 'c s'): " a
    note "   -> $a"
}
# toggle <a> <b> <seconds> <interval>: switch the data pins between two values
toggle() {
    local end=$((SECONDS + $3))
    while [ $SECONDS -lt $end ]; do wr $BASE "$1"; sleep "$4"; wr $BASE "$2"; sleep "$4"; done
}

start=$(rd $BASE)
note "Relay board test $(date -Is)"
note "data 0x378=$start  status 0x379=$(rd $((BASE + 1)))  control 0x37a=$(rd $((BASE + 2)))"
note "(the data pins are put back to $start at the end)"
echo
read -r -p "Is a test device pinging across WAN-LAN, and is the bridge NOT set up? (y/n) " ok
[ "$ok" = y ] || exit 0

step=0
run() {  # run <description> <command...>
    step=$((step + 1))
    echo
    note "Step $step: $1"
    read -r -p "   Press Enter to run it (s to skip) " k
    [ "$k" = s ] && { note "   skipped"; return; }
    shift
    "$@"
    note "   pins now: data=$(rd $BASE) status=$(rd $((BASE + 1)))"
    ask
}

run "D2 heartbeat: pin 4 on/off every 0.5 s for 15 s (does a heartbeat re-arm the relay?)" toggle 0x04 0x00 15 0.5
run "D2 heartbeat fast: on/off every 0.1 s for 10 s" toggle 0x04 0x00 10 0.1
run "Leave D2 on, wait 10 s" sh -c "printf '\\004' | dd of=/dev/port bs=1 seek=$((BASE)) count=1 2>/dev/null; sleep 10"
for bit in 0 1 3 4 5 6 7; do
    v=$((1 << bit))
    run "D2 on + pin $((bit + 2)) (D$bit) heartbeat every 0.5 s for 10 s" toggle $((0x04 | v)) 0x04 10 0.5
done
run "All pins heartbeat (0xff / 0x00) every 0.5 s for 10 s" toggle 0xff 0x00 10 0.5
run "Status pins while D2 toggles (read 0x379 at each level)" sh -c "
  for i in 1 2 3; do printf '\\004' | dd of=/dev/port bs=1 seek=$((BASE)) count=1 2>/dev/null; sleep 0.3
    echo \"   D2 on:  status=\$(dd if=/dev/port bs=1 skip=$((BASE + 1)) count=1 2>/dev/null | od -An -tx1)\"
    printf '\\000' | dd of=/dev/port bs=1 seek=$((BASE)) count=1 2>/dev/null; sleep 0.3
    echo \"   D2 off: status=\$(dd if=/dev/port bs=1 skip=$((BASE + 1)) count=1 2>/dev/null | od -An -tx1)\"
  done | tee -a $log"

wr $BASE "0x$start"
echo
note "Pins put back to $start. Done: $(pwd)/$log"
echo "Send the log file (it holds nothing personal)."
