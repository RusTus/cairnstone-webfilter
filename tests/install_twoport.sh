#!/bin/bash
# Runs inside the test box of tests/test_install.sh, last: a two-port box. The management port (mg1, fixed address
# in Debian's ifupdown) joins the bridge with another port, and its address moves onto the bridge:
#
#   admin (10.8.0.1) ── mg1 ─[ br0 = 10.8.0.38 on the box ]─ up1 ── router side
#
# Checks the address and MAC move, the 2-minute undo puts the port back as it was, and confirm/remove.
# shellcheck disable=SC2034
set -uo pipefail
fails=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
ping_box() { ip netns exec admin ping -c 1 -W 2 10.8.0.38 >/dev/null 2>&1; }
wait_for() { for _ in $(seq 1 30); do eval "$1" && return 0; sleep 0.5; done; return 1; }

wsa-bridge remove >/dev/null 2>&1 || true
ip netns add admin
ip netns add router
ip link add mg1 type veth peer name a0 netns admin
ip link add up1 type veth peer name r1 netns router
ip -n admin addr add 10.8.0.1/24 dev a0
ip -n admin link set a0 up
ip -n router link set r1 up
udevadm trigger --subsystem-match=net --action=add && udevadm settle
mkdir -p /etc/network/interfaces.d
cp /etc/network/interfaces /tmp/interfaces.before 2>/dev/null || true
printf 'allow-hotplug mg1\niface mg1 inet static\n    address 10.8.0.38\n    netmask 255.255.255.0\n' > /etc/network/interfaces.d/mg1
cp /etc/network/interfaces.d/mg1 /tmp/mg1.before
ifup mg1
mac=$(cat /sys/class/net/mg1/address)
check "two-port test network: the box answers on mg1" "wait_for ping_box"

# (WSA_MGMT: the test box's real default route is the container's own; mg1 stands in for the management port)
export WSA_MGMT=mg1 WSA_SKIP_LOOPCHECK=1
wsa-bridge apply up1 mg1 >/tmp/apply2.out 2>&1
check "apply: says the address moved onto the bridge" "grep -q 'on the bridge now' /tmp/apply2.out || { cat /tmp/apply2.out; false; }"
check "both ports in br0" "wait_for '[ -d /sys/class/net/br0/brif/mg1 ] && [ -d /sys/class/net/br0/brif/up1 ]'"
check "the address is on br0, not on mg1" "wait_for \"ip -4 -o addr show dev br0 | grep -q ' 10.8.0.38/24 '\" && ! ip -4 -o addr show dev mg1 | grep -q inet"
check "br0 has the management port's MAC (same DHCP lease, same ARP)" "[ \"\$(cat /sys/class/net/br0/address)\" = '$mac' ]"
check "Debian's settings for mg1 set aside" "! grep -Eq '^[[:space:]]*iface mg1' /etc/network/interfaces.d/mg1"
check "the box answers through the bridge" "wait_for ping_box"
st=$(wsa-bridge status)
check "status: management address on the bridge" "[[ \"\$st\" == *'Management address on the bridge'* ]]"
wsa-bridge swap >/dev/null
check "swap keeps the two-port note" "grep -qx mgmt=mg1 /etc/wsa/bridge && grep -qx wan=mg1 /etc/wsa/bridge"
wsa-bridge swap >/dev/null

# not confirmed: the undo (what the 2-minute timer runs)
wsa-bridge remove --reverted >/dev/null 2>&1
check "undo: bridge gone" "[ ! -d /sys/class/net/br0 ]"
check "undo: Debian's settings for mg1 back exactly" "cmp -s /etc/network/interfaces.d/mg1 /tmp/mg1.before"
check "undo: the address is back on mg1" "wait_for \"ip -4 -o addr show dev mg1 | grep -q ' 10.8.0.38/24 '\""
check "undo: the box answers on mg1 again" "wait_for ping_box"

# again, kept this time, then removed by the admin
wsa-bridge apply up1 mg1 >/dev/null 2>&1
wait_for "ip -4 -o addr show dev br0 | grep -q ' 10.8.0.38/24 '"
wsa-bridge confirm >/dev/null
check "kept: still on the bridge after confirm" "grep -q confirmed=yes /etc/wsa/bridge && wait_for ping_box"
check "a second apply over it is refused (it would drop the address)" "! wsa-bridge apply up1 mg1 >/dev/null 2>&1 && wait_for ping_box"
wsa-bridge remove >/dev/null 2>&1
check "removed: the address is back on mg1" "wait_for \"ip -4 -o addr show dev mg1 | grep -q ' 10.8.0.38/24 '\" && wait_for ping_box"
check "removed: settings back, nothing left over" "cmp -s /etc/network/interfaces.d/mg1 /tmp/mg1.before && [ ! -e /etc/wsa/bridge-mgmt ]"

# a port Debian's settings do not cover cannot be moved
unset WSA_MGMT
ifdown --force mg1 >/dev/null 2>&1; rm -f /etc/network/interfaces.d/mg1
ip addr add 10.8.0.38/24 dev mg1; ip link set mg1 up
out=$(WSA_MGMT=mg1 wsa-bridge apply up1 mg1 2>&1)
check "management port not in /etc/network/interfaces: refused with the reason" "[[ \"\$out\" == *'managed by something else'* ]] && [ ! -d /sys/class/net/br0 ]"

echo
[ "$fails" = 0 ] && echo "all ok" || { echo "$fails FAILED"; exit 1; }
