# shellcheck shell=bash
# Shared shell helpers (sourced). WSA_SYSFS can point at a fake /sys/class/net for tests.

WSA_SYSFS="${WSA_SYSFS:-/sys/class/net}"
WSA_DMI="${WSA_DMI:-/sys/class/dmi/id}"
# boards whose WAN port is the second of the pair in bus order (seen on two units: the cables had to be swapped)
WSA_WAN_SECOND_BOARDS="MS-7994"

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

# The network chip of a port (PCI vendor:device), e.g. 8086:1533.
wsa_port_model() {
  printf '%s:%s\n' "$(cat "$WSA_SYSFS/$1/device/vendor" 2>/dev/null)" "$(cat "$WSA_SYSFS/$1/device/device" 2>/dev/null)"
}

# The WAN/LAN pair on appliances: the one chip model fitted exactly twice (two identical add-in cards), when
# the rest of the ports are different. Prints the two ports in bus order, or nothing.
wsa_twin_ports() {
  local n m
  declare -A count=() first=() second=()
  while read -r n; do
    m=$(wsa_port_model "$n")
    [ "$m" = ":" ] && continue
    count[$m]=$(( ${count[$m]:-0} + 1 ))
    if [ -z "${first[$m]:-}" ]; then first[$m]=$n; else second[$m]=$n; fi
  done < <(wsa_ether_ports)
  local twins=() k
  for k in "${!count[@]}"; do [ "${count[$k]}" = 2 ] && twins+=("$k"); done
  [ "${#twins[@]}" = 1 ] || return 0
  [ "$(wsa_ether_ports | wc -l)" -gt 2 ] || return 0      # two ports in all: nothing to tell apart
  printf '%s\n%s\n' "${first[${twins[0]}]}" "${second[${twins[0]}]}"
}

# Is this a board whose WAN is the second port of the pair? (reads the board's name from /sys, nothing more)
wsa_wan_second() {
  local id b
  id="$(cat "$WSA_DMI/board_name" "$WSA_DMI/product_name" 2>/dev/null)"
  for b in $WSA_WAN_SECOND_BOARDS; do
    printf '%s\n' "$id" | grep -qF "$b" && return 0
  done
  return 1
}

# Print "mgmt=X wan=Y lan=Z" (empty values when it cannot tell). Two identical ports among different ones are
# WAN and LAN (appliances: two matching add-in cards beside the onboard port); otherwise the ports after the
# management port, in bus order. On boards listed in WSA_WAN_SECOND_BOARDS the pair is the other way round.
wsa_suggest_ports() {
  local out wan lan
  out=$(_wsa_suggest_ports)
  if wsa_wan_second; then
    wan=$(printf '%s\n' "$out" | sed -n 's/^wan=//p'); lan=$(printf '%s\n' "$out" | sed -n 's/^lan=//p')
    if [ -n "$wan" ] && [ -n "$lan" ]; then
      out=$(printf '%s\n' "$out" | sed -e "s/^wan=.*/wan=$lan/" -e "s/^lan=.*/lan=$wan/")
    fi
  fi
  printf '%s\n' "$out"
}

_wsa_suggest_ports() {
  local mgmt rest twins
  mgmt=$(wsa_mgmt_iface)
  mapfile -t twins < <(wsa_twin_ports)
  if [ "${#twins[@]}" = 2 ] && ! printf '%s\n' "${twins[@]}" | grep -qxF "${mgmt:-}"; then
    if [ -z "$mgmt" ]; then
      mapfile -t rest < <(wsa_ether_ports | grep -vxF -e "${twins[0]}" -e "${twins[1]}")
      [ "${#rest[@]}" = 1 ] && mgmt=${rest[0]}
    fi
    printf 'mgmt=%s\nwan=%s\nlan=%s\n' "$mgmt" "${twins[0]}" "${twins[1]}"
    return
  fi
  mapfile -t rest < <(wsa_ether_ports | grep -vxF "${mgmt:-}")
  if [ "${#rest[@]}" -ge 2 ]; then
    printf 'mgmt=%s\nwan=%s\nlan=%s\n' "$mgmt" "${rest[0]}" "${rest[1]}"
  elif [ "${#rest[@]}" = 1 ] && [ -n "$mgmt" ]; then
    # a two-port box: the management port (already on the network) is LAN and its address moves onto the bridge
    printf 'mgmt=%s\nwan=%s\nlan=%s\ntwo_port=yes\n' "$mgmt" "${rest[0]}" "$mgmt"
  else
    printf 'mgmt=%s\nwan=\nlan=\n' "$mgmt"
  fi
}

wsa_print_ports() {
  local mgmt n mac link role w=4
  mgmt=$(wsa_mgmt_iface)
  # the name column as wide as the longest name (USB adapters have long ones: enx followed by the MAC)
  while read -r n; do [ ${#n} -gt $w ] && w=${#n}; done < <(wsa_ether_ports)
  printf "  %-${w}s  %-17s  %-8s  %s\n" PORT MAC LINK ROLE
  while read -r n; do
    mac=$(cat "$WSA_SYSFS/$n/address" 2>/dev/null)
    link=$(cat "$WSA_SYSFS/$n/operstate" 2>/dev/null)
    # not turned on yet (WAN and LAN come on when they join the bridge): "disabled", not the kernel's "down" or
    # the "unknown" some USB adapters report
    [ $(( $(cat "$WSA_SYSFS/$n/flags" 2>/dev/null || echo 0) & 1 )) = 0 ] && link=disabled
    role=""
    [ "$n" = "$mgmt" ] && role="management (SSH / web UI)"
    if [ -s /etc/wsa/bridge ]; then  # the bridge is set up: its roles, not the installer's guess
      grep -qx "wan=$n" /etc/wsa/bridge && role="WAN (bridge, to the router)"
      grep -qx "lan=$n" /etc/wsa/bridge && role="LAN (bridge, to the network)"
    else
      grep -qx "wan=$n" /etc/wsa/ports.suggested 2>/dev/null && role="suggested WAN"
      grep -qx "lan=$n" /etc/wsa/ports.suggested 2>/dev/null && role="suggested LAN"
      [ "$n" = "$mgmt" ] && grep -qx "lan=$n" /etc/wsa/ports.suggested 2>/dev/null && role="management, suggested LAN (two ports)"
    fi
    printf "  %-${w}s  %-17s  %-8s  %s\n" "$n" "$mac" "$link" "$role"
  done < <(wsa_ether_ports)
}
