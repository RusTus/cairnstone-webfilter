# shellcheck shell=bash
# Shared shell helpers (sourced). WSA_SYSFS can point at a fake /sys/class/net for tests.

WSA_SYSFS="${WSA_SYSFS:-/sys/class/net}"

# The interface the default route uses: the management port (keeps the admin's SSH session alive).
wsa_mgmt_iface() {
  if [ -n "${WSA_MGMT:-}" ]; then echo "$WSA_MGMT"; return; fi
  ip -4 route show default 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}'
}

# Physical wired Ethernet ports, in bus order (type 1 = Ethernet, has a device, not wireless/bridge/virtual).
wsa_ether_ports() {
  local p n
  for p in "$WSA_SYSFS"/*; do
    n=${p##*/}
    [ "$n" = lo ] && continue
    [ -e "$p/device" ] || continue
    [ -d "$p/wireless" ] && continue
    [ -d "$p/bridge" ] && continue
    [ "$(cat "$p/type" 2>/dev/null)" = 1 ] || continue
    printf '%s %s\n' "$(readlink -f "$p/device" 2>/dev/null)" "$n"
  done | sort | awk '{print $2}'
}

# Print "mgmt=X wan=Y lan=Z" (empty values when it cannot tell).
wsa_suggest_ports() {
  local mgmt rest
  mgmt=$(wsa_mgmt_iface)
  mapfile -t rest < <(wsa_ether_ports | grep -vxF "${mgmt:-}")
  if [ "${#rest[@]}" -ge 2 ]; then
    printf 'mgmt=%s\nwan=%s\nlan=%s\n' "$mgmt" "${rest[0]}" "${rest[1]}"
  else
    printf 'mgmt=%s\nwan=\nlan=\n' "$mgmt"
  fi
}

wsa_print_ports() {
  local mgmt n mac link role
  mgmt=$(wsa_mgmt_iface)
  printf '  %-12s %-19s %-6s %s\n' PORT MAC LINK ROLE
  while read -r n; do
    mac=$(cat "$WSA_SYSFS/$n/address" 2>/dev/null)
    link=$(cat "$WSA_SYSFS/$n/operstate" 2>/dev/null)
    role=""
    [ "$n" = "$mgmt" ] && role="management (SSH / web UI)"
    grep -qx "wan=$n" /etc/wsa/ports.suggested 2>/dev/null && role="suggested WAN"
    grep -qx "lan=$n" /etc/wsa/ports.suggested 2>/dev/null && role="suggested LAN"
    printf '  %-12s %-19s %-6s %s\n' "$n" "$mac" "$link" "$role"
  done < <(wsa_ether_ports)
}
