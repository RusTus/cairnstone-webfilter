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
check "only one spare port: no WAN/LAN guess" "$(wsa_suggest_ports | xargs)" "mgmt=ens33 wan= lan="

exit $fail
