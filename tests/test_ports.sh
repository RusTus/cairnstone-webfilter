#!/bin/bash
# Port detection against a fake /sys/class/net shaped like a VMware VM with three adapters,
# plus things that must be ignored (loopback, Wi-Fi, an existing bridge, a virtual interface).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT

mk() {  # mk NAME BUSADDR TYPE [extra-dir]
  mkdir -p "$t/net/$1" "$t/dev/$2"
  ln -s "$t/dev/$2" "$t/net/$1/device"
  echo "$3" > "$t/net/$1/type"
  echo "00:0c:29:00:00:0$4" > "$t/net/$1/address"
  echo up > "$t/net/$1/operstate"
}
mk ens37 0000:02:05.0 1 3
mk ens33 0000:02:01.0 1 1
mk ens36 0000:02:04.0 1 2
mk wlp3s0 0000:03:00.0 1 4 && mkdir "$t/net/wlp3s0/wireless"
mkdir -p "$t/net/lo" "$t/net/br9/bridge" "$t/net/veth0"
echo 772 > "$t/net/lo/type"

export WSA_SYSFS="$t/net" WSA_MGMT=ens33
# shellcheck source=../tools/wsa-common.sh
. "$here/../tools/wsa-common.sh"

fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fail=1; fi; }

check "ethernet ports in bus order" "$(wsa_ether_ports | xargs)" "ens33 ens36 ens37"
check "suggestion" "$(wsa_suggest_ports | xargs)" "mgmt=ens33 wan=ens36 lan=ens37"

rm -rf "$t/net/ens37"
check "only one spare port (a two-port box): the management port is LAN" "$(wsa_suggest_ports | xargs)" "mgmt=ens33 wan=ens36 lan=ens33 two_port=yes"

# an appliance: onboard Realtek on the highest bus number, two identical add-in cards (the 410 version 2 layout)
rm -rf "${t:?}/net" "${t:?}/dev"
chip() { echo "$2" > "$t/dev/$1/vendor"; echo "$3" > "$t/dev/$1/device"; }
mk enp1s0 0000:01:00.0 1 1 && chip 0000:01:00.0 0x10ec 0x8168
mk enp2s0 0000:02:00.0 1 2 && chip 0000:02:00.0 0x10ec 0x8168
mk enp3s0 0000:03:00.0 1 3 && chip 0000:03:00.0 0x10ec 0x8136
export WSA_MGMT=enp3s0
check "twin cards are WAN/LAN" "$(wsa_suggest_ports | xargs)" "mgmt=enp3s0 wan=enp1s0 lan=enp2s0"
export WSA_MGMT=""
wsa_mgmt_iface() { :; }   # no network yet
check "management = the odd one out, before any network" "$(wsa_suggest_ports | xargs)" "mgmt=enp3s0 wan=enp1s0 lan=enp2s0"
# shellcheck source=../tools/wsa-common.sh
. "$here/../tools/wsa-common.sh"
export WSA_MGMT=enp1s0
check "management on a twin: back to bus order" "$(wsa_suggest_ports | xargs)" "mgmt=enp1s0 wan=enp2s0 lan=enp3s0"
chip 0000:03:00.0 0x10ec 0x8168; export WSA_MGMT=enp3s0
check "three identical ports: bus order" "$(wsa_suggest_ports | xargs)" "mgmt=enp3s0 wan=enp1s0 lan=enp2s0"

# the H110 appliance (MSI MS-7994): WAN is the second of the pair
mkdir -p "$t/dmi"; echo "H110M ECO-S01 (MS-7994)" > "$t/dmi/board_name"; export WSA_DMI="$t/dmi"
check "MS-7994: WAN is the second port" "$(wsa_suggest_ports | xargs)" "mgmt=enp3s0 wan=enp2s0 lan=enp1s0"
echo "Some Other Board" > "$t/dmi/board_name"
check "other boards: bus order" "$(wsa_suggest_ports | xargs)" "mgmt=enp3s0 wan=enp1s0 lan=enp2s0"
rm "$t/dmi/board_name"
check "no board name: bus order" "$(wsa_suggest_ports | xargs)" "mgmt=enp3s0 wan=enp1s0 lan=enp2s0"

# The bridge asks the DHCP server with dhcpcd's own client ID (same lease, same address); test values only
eval "$(sed -n '/^dhcp_ident() {/,/^}/p' "$here/../tools/wsa-bridge")"
echo "00:01:00:01:2a:00:00:01:02:00:00:00:00:01" > "$t/duid"; : > "$t/dhcpcd.conf"
# shellcheck disable=SC2034  # read by dhcp_ident
DHCPCD_DUID="$t/duid" DHCPCD_CONF="$t/dhcpcd.conf"
check "DHCP ID: dhcpcd's DUID and IAID" "$(dhcp_ident 02:00:00:00:00:01 | xargs)" \
  "ClientIdentifier=duid IAID=1 DUIDType=link-layer-time DUIDRawData=00:01:2a:00:00:01:02:00:00:00:00:01"
echo clientid > "$t/dhcpcd.conf"
check "DHCP ID: dhcpcd set to send the MAC" "$(dhcp_ident 02:00:00:00:00:01)" "ClientIdentifier=mac"
: > "$t/dhcpcd.conf"; rm "$t/duid"
check "DHCP ID: no DUID yet" "$(dhcp_ident 02:00:00:00:00:01)" "ClientIdentifier=mac"

exit $fail
