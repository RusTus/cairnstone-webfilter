#!/bin/bash
# Installer, normally run by get.sh. Turns a minimal Debian 13 into a filter box.
# It never changes the network setup the current SSH session uses: the bridge is set up afterwards with
# `wsa-bridge apply`, which undoes itself unless confirmed.
# Hardware (bypass relays, watchdog) is never probed or enabled here - that is opt-in, in /etc/wsa/guard.toml.
set -euo pipefail

SRC="${WSA_SRC:-$(cd "$(dirname "$0")" && pwd)}"
die() { echo "Error: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
[ -f "$SRC/wsa-guard" ] || die "wsa-guard binary missing in $SRC"

echo "==> Installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q -o Acquire::Retries=3 nftables iproute2 ethtool ca-certificates curl

echo "==> Installing files"
install -d -m 755 /etc/wsa /usr/local/lib/wsa
install -m 755 "$SRC/wsa-guard" /usr/local/sbin/wsa-guard
install -m 755 "$SRC/tools/wsa-bridge" /usr/local/sbin/wsa-bridge
install -m 644 "$SRC/tools/wsa-common.sh" /usr/local/lib/wsa/common.sh
install -m 644 "$SRC/systemd/wsa-guard.service" /etc/systemd/system/wsa-guard.service
# keep an existing config (the admin may have enabled hardware in it)
[ -e /etc/wsa/guard.toml ] || install -m 644 "$SRC/guard/guard.vm.toml" /etc/wsa/guard.toml
# (the health part of `check` fails until the bridge exists - only the config must be valid here)
check_out=$(/usr/local/sbin/wsa-guard --config /etc/wsa/guard.toml check 2>&1 || true)
case "$check_out" in *"config OK"*) ;; *) die "/etc/wsa/guard.toml is not valid: $check_out" ;; esac
printf 'branch=%s\ninstalled=%s\n' "${WSA_BRANCH:-local}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > /etc/wsa/build

echo "==> Detecting network ports"
# shellcheck source=tools/wsa-common.sh
. /usr/local/lib/wsa/common.sh
wsa_suggest_ports > /etc/wsa/ports.suggested
wsa_print_ports

echo "==> Starting the guard"
systemctl daemon-reload
systemctl enable --now wsa-guard.service >/dev/null 2>&1
systemctl restart wsa-guard.service

mgmt_ip=$(ip -4 -o addr show dev "$(wsa_mgmt_iface)" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)
cat <<EOF

Installed.
  Management address: ${mgmt_ip:-unknown}
  Next: put WAN and LAN into the filtering bridge (undoes itself unless you confirm):
      sudo wsa-bridge apply
  Status:
      sudo wsa-bridge status
EOF
