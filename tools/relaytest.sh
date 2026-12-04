#!/bin/bash
# Relay board test for appliances whose bypass relays hang off the parallel port (MSI H110 platform).
# Manual and opt-in: run it yourself, with the bridge NOT set up and a test device pinging across WAN-LAN.
# Without a bridge the box forwards nothing, so "inline" shows as the ping stopping; every step ends by
# putting the pins back. Pulling the power always returns the relays to bypass (WAN-LAN joined).
#
#   sudo bash relaytest.sh            first round: each data pin on its own (writes relaytest-<date>.log)
#   sudo bash relaytest.sh 2          second round: the watchdog line (D4) fed together with the switch (D3)
#   sudo bash relaytest.sh 3          third round: the control lines (0x37A: strobe, autofeed, init, select-in)
#   sudo bash relaytest.sh 4          fourth round, automatic: which settings give the WAN/LAN network ports a link
#   sudo bash relaytest.sh 5          fifth round, automatic: for settings that give a link, what the cards are linked to
#   sudo bash relaytest.sh 6          sixth round: inline with a temporary bridge (laptop Wi-Fi off), then without
#
# For each step it asks what you heard and saw: c = click, s = ping stopped, b = ping came back, n = nothing.
set -u
[ "$(id -u)" = 0 ] || { echo "Run as root: sudo bash $0"; exit 1; }
[ -e /dev/port ] || { echo "/dev/port is missing"; exit 1; }
BASE=0x378
ROUND=${1:-1}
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
# nics: the WAN/LAN ports. $NICS if given (NICS="enp1s0 enp2s0"); else the two ports with the same network chip
# when the others differ (two identical add-in cards); else the Intel igb ports; else every wired PCI port except
# the management port (the one with the default route).
nics() {
    if [ -n "${NICS:-}" ]; then printf '%s\n' $NICS; return; fi
    local twins
    twins=$(for n in /sys/class/net/*; do
        [ -e "$n/device/vendor" ] && [ ! -e "$n/wireless" ] || continue
        echo "$(cat "$n/device/vendor"):$(cat "$n/device/device") $(basename "$n")"; done | sort \
        | awk '{c[$1]++; p[$1] = p[$1] " " $2; t++} END {for (k in c) if (c[k] == 2) {n++; w = p[k]} if (n == 1 && t > 2) print w}')
    if [ -n "$twins" ]; then printf '%s\n' $twins; return; fi
    local n mg igb=() all=()
    mg=$(ip -o route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' | head -1)
    for n in /sys/class/net/*; do
        [ -e "$n/device" ] && [ ! -e "$n/wireless" ] || continue
        [ "$(basename "$n")" = "$mg" ] && continue
        [ "$(basename "$(readlink -f "$n/device/driver" 2>/dev/null)")" = igb ] && igb+=("$(basename "$n")")
        all+=("$(basename "$n")")
    done
    if [ ${#igb[@]} -gt 0 ]; then printf '%s\n' "${igb[@]}"; else printf '%s\n' "${all[@]}"; fi
}
toggle() {
    local end=$((SECONDS + $3))
    while [ $SECONDS -lt $end ]; do wr $BASE "$1"; sleep "$4"; wr $BASE "$2"; sleep "$4"; done
}

start=$(rd $BASE)
startc=$(rd $((BASE + 2)))
note "Relay board test, round $ROUND, $(date -Is)"
note "data 0x378=$start  status 0x379=$(rd $((BASE + 1)))  control 0x37a=$(rd $((BASE + 2)))"
note "(the data pins are put back to $start and the control lines to $startc at the end)"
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

if [ "$ROUND" = 6 ]; then
# Round 6. Round 5 on a 410 v3: D3 on or D4 fed links both cards to the jacks (frames from the network arrive,
# none pass card to card). The ping never stopped, probably because the laptop pinged over Wi-Fi. Now with a
# temporary bridge (wsatest0, no address) between the cards: inline + bridge should pass the ping through the
# box (the cards' sent counters rise), inline without the bridge should stop it, and stopping the D4 heartbeat
# should drop back to bypass. The bridge is removed at the end.
mapfile -t NICS < <(nics)
[ ${#NICS[@]} = 2 ] || { echo "Expected two WAN/LAN ports, found: ${NICS[*]} (set NICS=\"name1 name2\")"; exit 1; }
A=${NICS[0]}; B=${NICS[1]}; BR=wsatest0
for n in $A $B; do [ -e /sys/class/net/$n/master ] && { echo "$n is already in a bridge; stopping"; exit 1; }; done
echo "Turn the laptop's Wi-Fi OFF so its ping can only go over the cable."
was_up=()
for n in $A $B; do (( $(cat /sys/class/net/$n/flags) & 1 )) && was_up+=("$n"); done
C=$((BASE + 2)); c0=$((0x$startc & 0xdf))
car() { cat /sys/class/net/$1/carrier 2>/dev/null || echo 0; }
tx() { cat /sys/class/net/$1/statistics/tx_packets; }
FEED=""
feed_on() { ( while :; do wr $BASE $(($1 | 0x10)); sleep 0.25; wr $BASE $(($1 & ~0x10 & 0xff)); sleep 0.25; done ) & FEED=$!; }
feed_off() { [ -n "$FEED" ] && { kill $FEED; wait $FEED 2>/dev/null; FEED=""; }; }
br_up() { ip link add $BR type bridge 2>/dev/null; ip link set $BR addrgenmode none 2>/dev/null
          for n in $A $B; do ip link set $n master $BR; ip link set $n up; done; ip link set $BR up; }
br_down() { ip link del $BR 2>/dev/null; }
cleanup() { feed_off; br_down; wr $BASE 0x00; wr $C $c0
    for n in $A $B; do case " ${was_up[*]} " in *" $n "*) ;; *) ip link set "$n" down;; esac; done; }
trap 'cleanup; exit 1' INT TERM
# watch <seconds>: links and frames sent by each card (the bridge forwarding) over that time
watch() {
    local ta tb la="" lb="" i
    ta=$(tx $A); tb=$(tx $B)
    for i in $(seq $(($1 * 2))); do sleep 0.5; la+=$(car $A); lb+=$(car $B); done
    note "   link every 0.5 s: $A $la  $B $lb"
    note "   frames sent: $A $(( $(tx $A) - ta )), $B $(( $(tx $B) - tb ))  (forwarded by the bridge when inline)"
}
p1() { br_up; feed_on 0x00; watch 20; }
p2() { br_down; for n in $A $B; do ip link set $n up; done; watch 15; }
p3() { br_up; feed_off; wr $BASE 0x00; watch 15; }
p4() { wr $BASE 0x08; watch 20; wr $BASE 0x00; }
run "Bridge up and D4 fed, 20 s: the ping should go through the box (expect a 2-3 s gap as it switches)" p1
run "Bridge removed, D4 still fed, 15 s: the ping should STOP" p2
run "Bridge back, D4 heartbeat stopped, 15 s: back to bypass after a few seconds, the ping comes back" p3
run "D3 on with the bridge, 20 s: does D3 alone also pass the ping through the box?" p4
cleanup
note "Bridge removed, network cards put back."
elif [ "$ROUND" = 5 ]; then
# Round 5, automatic. Round 4 on a 410 v3: D3, D5 and a fed D4 gave both cards a link, yet the ping across WAN-LAN
# never stopped. So where do the cards' cables go? Either to each other (bypass keeps the cards linked) or to the
# jacks as a tap. For each setting: wait until no card has a link (so nothing carries over from the step before),
# apply it, record each card's link every 0.5 s for 10 s, then while it is still held: send test frames out of
# each card and count them on the other (cards wired to each other), and count frames each card receives from
# outside (cards on the jacks). Needs python3. Nothing is forwarded: no address, no bridge.
command -v python3 >/dev/null || { echo "python3 is needed"; exit 1; }
mapfile -t NICS < <(nics)
[ ${#NICS[@]} = 2 ] || { echo "Expected two WAN/LAN ports, found: ${NICS[*]} (set NICS=\"name1 name2\")"; exit 1; }
A=${NICS[0]}; B=${NICS[1]}
note "Network cards checked: $A $B"
was_up=()
for n in $A $B; do (( $(cat /sys/class/net/$n/flags) & 1 )) && was_up+=("$n"); ip link set "$n" up; done
C=$((BASE + 2)); c0=$((0x$startc & 0xdf))
car() { cat /sys/class/net/$1/carrier 2>/dev/null || echo 0; }
rx() { cat /sys/class/net/$1/statistics/rx_packets; }
# frames <from> <to>: send 20 test frames (ethertype 0x88b5, local experimental) out of <from>, count them on <to>
frames() {
    python3 -I - "$1" "$2" <<'PY'
import socket, sys, time
a, b = sys.argv[1], sys.argv[2]
r = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88b5)); r.bind((b, 0)); r.settimeout(0.1)
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((a, 0))
frame = b"\xff" * 6 + b"\x02\x00\x00\x00\x00\x01" + b"\x88\xb5" + b"relaytest" + b"\0" * 40
for _ in range(20):
    try: s.send(frame)
    except OSError: pass
    time.sleep(0.02)
n, end = 0, time.time() + 1
while time.time() < end:
    try:
        d = r.recv(2048)
        if b"relaytest" in d: n += 1
    except socket.timeout: pass
print(n)
PY
}
FEED=""
feed_on() { ( while :; do wr $BASE $(($1 | 0x10)); sleep 0.25; wr $BASE $(($1 & ~0x10 & 0xff)); sleep 0.25; done ) & FEED=$!; }
feed_off() { [ -n "$FEED" ] && { kill $FEED; wait $FEED 2>/dev/null; FEED=""; }; }
settle() {  # back to rest, then wait (up to 30 s) until neither card has a link
    wr $BASE 0x00; wr $C $c0
    local end=$((SECONDS + 30))
    while [ $SECONDS -lt $end ]; do [ "$(car $A)$(car $B)" = 00 ] && return; sleep 0.5; done
    note "   (links still up after 30 s at rest: $A=$(car $A) $B=$(car $B))"
}
# check <name> <data> <control> <feed D4: 0/1>
check() {
    settle
    wr $C "$3"
    if [ "$4" = 1 ]; then feed_on "$2"; else wr $BASE "$2"; fi
    local ta="" tb="" i
    for i in $(seq 20); do sleep 0.5; ta+=$(car $A); tb+=$(car $B); done
    local ra rb ab ba sp
    ra=$(rx $A); rb=$(rx $B); sleep 3; ra=$(( $(rx $A) - ra )); rb=$(( $(rx $B) - rb ))
    ab=$(frames $A $B); ba=$(frames $B $A)
    sp="$(cat /sys/class/net/$A/speed 2>/dev/null)/$(cat /sys/class/net/$B/speed 2>/dev/null)"
    feed_off
    note "   $1  (data=$(printf %02x $(($2))) ctl=$(printf %02x $(($3))) feed=$4)"
    note "      link every 0.5 s: $A $ta   $B $tb   speed $sp"
    note "      frames from outside in 3 s: $A $ra, $B $rb;  test frames $A->$B $ab/20, $B->$A $ba/20"
}
note "Before: $A=$(car $A) $B=$(car $B)"
read -r -p "Press Enter to start (about 5 minutes; keep the laptop pinging, cables plugged in) " _
check "rest" 0x00 $c0 0
check "D3 on" 0x08 $c0 0
check "D5 on" 0x20 $c0 0
check "D3 and D5 on" 0x28 $c0 0
check "D4 on (steady)" 0x10 $c0 0
check "D4 fed" 0x00 $c0 1
check "D4 fed + D3 on" 0x08 $c0 1
check "D4 fed + D5 on" 0x20 $c0 1
check "control bit 2 (init)" 0x00 $((c0 ^ 4)) 0
check "control bit 3 (select-in)" 0x00 $((c0 ^ 8)) 0
settle
for n in $A $B; do case " ${was_up[*]} " in *" $n "*) ;; *) ip link set "$n" down;; esac; done
note "Network cards put back."
elif [ "$ROUND" = 4 ]; then
# Round 4, automatic. In bypass the relays join the WAN and LAN jacks to each other and the two network
# cards see no cable; inline, the jacks are wired to the cards and they see a link. So each setting is
# judged by the cards' carrier, not by ear. The cards are switched on (no address, no bridge: nothing is
# forwarded) and put back down at the end. Each setting is held 8 s (a link takes 2-4 s to come up).
mapfile -t NICS < <(nics)
[ ${#NICS[@]} -gt 0 ] || { echo "No WAN/LAN network ports found (set NICS=\"name1 name2\")"; exit 1; }
note "Network cards checked: ${NICS[*]}"
was_up=()
for n in "${NICS[@]}"; do
    (( $(cat /sys/class/net/$n/flags) & 1 )) && was_up+=("$n")
    ip link set "$n" up
done
C=$((BASE + 2)); c0=$((0x$startc & 0xdf))
links() { local o=""; for n in "${NICS[@]}"; do o+="$n=$(cat /sys/class/net/$n/carrier 2>/dev/null || echo ?) "; done; echo "$o"; }
# check <name> <data> <control> <feed D4: 0/1>
check() {
    local best="" t end=$((SECONDS + 8)) i=0
    wr $C "$3"
    while [ $SECONDS -lt $end ]; do
        if [ "$4" = 1 ]; then
            if [ $((i % 2)) = 0 ]; then wr $BASE $(($2 | 0x10)); else wr $BASE $(($2 & ~0x10 & 0xff)); fi
        else wr $BASE "$2"; fi
        i=$((i + 1)); sleep 0.25
        t=$(links); case "$t" in *=1*) best="$t";; esac
    done
    printf '   %-34s data=%02x ctl=%02x feed=%s  %s\n' "$1" $(($2)) $(($3)) "$4" "${best:+LINK: $best}${best:-no link}" | tee -a "$log"
    wr $BASE 0x00; wr $C $c0; sleep 4     # back to rest; give the relays time to drop
}
note "Before: $(links)"
read -r -p "Press Enter to start (about 6 minutes; keep the laptop and the WAN cable plugged in) " _
check "rest" 0x00 $c0 0
for b in 0 1 2 3 4 5 6 7; do check "D$b on" $((1 << b)) $c0 0; done
check "all data pins on" 0xff $c0 0
check "D4 fed" 0x00 $c0 1
for b in 0 1 2 3 5 6 7; do check "D4 fed + D$b on" $((1 << b)) $c0 1; done
check "D4 fed + all others on" 0xef $c0 1
for b in 0 1 2 3; do
    check "control bit $b" 0x00 $((c0 ^ (1 << b))) 0
    check "D4 fed + control bit $b" 0x00 $((c0 ^ (1 << b))) 1
done
check "D4 fed + all control bits" 0x00 $((c0 ^ 0x0f)) 1
for n in "${NICS[@]}"; do
    case " ${was_up[*]} " in *" $n "*) ;; *) ip link set "$n" down;; esac
done
note "Network cards put back. After: $(links)"
elif [ "$ROUND" = 3 ]; then
# Round 3. Rounds 1-2 on a 410 v3: D3 and D4 work two relays, but no data pin setting stopped the ping, so the
# data relays are on something else. The relay cable sits on the pin-1 end of the JLPT1 header, where the
# control lines are: strobe (bit 0), autofeed (bit 1), init (bit 2), select-in (bit 3) of 0x37A. Bit 5 (port
# direction) is always kept 0 (output); the upper bits are kept as they were.
C=$((BASE + 2))
c0=$((0x$startc & 0xdf))
ctl_toggle() {  # ctl_toggle <bit> <seconds>
    local end=$((SECONDS + $2)) v=$((1 << $1))
    while [ $SECONDS -lt $end ]; do wr $C $((c0 ^ v)); sleep 0.5; wr $C $c0; sleep 0.5; done
}
ctl_hold_fed() {  # ctl_hold_fed <bit> <seconds>: the control line changed and held while D4 is fed
    local v=$((1 << $1))
    toggle 0x10 0x00 3 0.25 &
    local hb=$!
    sleep 1; wr $C $((c0 ^ v)); note "   (control line changed: 0x37a=$(rd $C))"
    wait $hb
    toggle 0x10 0x00 $(($2 - 3)) 0.25
    wr $C $c0; wr $BASE 0x00
}
names=(strobe autofeed init select-in)
for b in 0 1 2 3; do
    run "Control line ${names[$b]} (0x37A bit $b) switched every 0.5 s for 10 s" ctl_toggle $b 10
done
for b in 0 1 2 3; do
    run "D4 fed, then ${names[$b]} (bit $b) changed and held, 12 s in all" ctl_hold_fed $b 12
done
all_ctl() { wr $C $((c0 ^ 0x0f)); note "   (0x37a=$(rd $C))"; sleep 8; wr $C $c0; }
run "All four control lines changed at once, held 8 s" all_ctl
elif [ "$ROUND" = 2 ]; then
# Round 2. Round 1 on a 410 v3: D3 (pin 5) clicks a relay on every change; D4 (pin 6) holds a relay while it
# keeps changing and lets go a few seconds after it stops (a watchdog). Neither alone put traffic inline.
# feed <on> <off> <seconds>: D4 heartbeat every 0.25 s; then timed how long until the release click.
feed() {
    toggle "$1" "$2" "$3" 0.25
    wr $BASE "$2"
    local t0=$SECONDS
    read -r -p "   Heartbeat stopped: press Enter when you hear the release click (or now if none) " _
    note "   release after about $((SECONDS - t0)) s"
}
run "D4 heartbeat with D3 on (0x18 / 0x08), 20 s" feed 0x18 0x08 20
run "D4 heartbeat with D3 and D2 on (0x1c / 0x0c), 20 s" feed 0x1c 0x0c 20
run "D4 heartbeat alone (0x10 / 0x00), 20 s, for comparison" feed 0x10 0x00 20
arm_then_set() { toggle 0x10 0x00 5 0.25; note "   (D3 on now)"; feed 0x18 0x08 15; }
run "D4 heartbeat first (5 s), then D3 on while it keeps going (15 s)" arm_then_set
run "D4 heartbeat with every other pin on (0xff / 0xef), 20 s" feed 0xff 0xef 20
run "D3 and D4 switching together (0x18 / 0x00), 20 s" feed 0x18 0x00 20
else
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

fi

wr $BASE "0x$start"
wr $((BASE + 2)) $((0x$startc & 0xdf))
echo
note "Pins put back to $start, control lines to $startc. Done: $(pwd)/$log"
echo "Send the log file (it holds nothing personal)."
