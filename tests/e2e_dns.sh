#!/bin/bash
# End-to-end DNS filter test on a simulated network (needs root; uses network namespaces):
#
#   client (10.9.0.5) ── [ br0 in "filter" ] ── router (10.9.0.1, dnsmasq as the DNS server)
#
# The client asks the router for names; the answers cross the filter's bridge, where wsa-dns rewrites them.
# Usage: sudo tests/e2e_dns.sh path/to/wsa-dns
set -euo pipefail
BIN=$(readlink -f "${1:?usage: e2e_dns.sh path/to/wsa-dns}")
T=$(mktemp -d)
NS="wsa-c wsa-f wsa-r"
cleanup() {
  [ -n "${DNS_PID:-}" ] && kill "$DNS_PID" 2>/dev/null || true
  [ -n "${MASQ_PID:-}" ] && kill "$MASQ_PID" 2>/dev/null || true
  for n in $NS; do ip netns del "$n" 2>/dev/null || true; done
  rm -rf "$T"
}
trap cleanup EXIT
cleanup_quiet() { for n in $NS; do ip netns del "$n" 2>/dev/null || true; done; }
cleanup_quiet

for n in $NS; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip link add c0 netns wsa-c type veth peer name lan netns wsa-f
ip link add r0 netns wsa-r type veth peer name wan netns wsa-f
ip -n wsa-f link add br0 type bridge
ip -n wsa-f link set lan master br0
ip -n wsa-f link set wan master br0
for i in lan wan br0; do ip -n wsa-f link set "$i" up; done
ip -n wsa-c addr add 10.9.0.5/24 dev c0 && ip -n wsa-c link set c0 up
ip -n wsa-r addr add 10.9.0.1/24 dev r0 && ip -n wsa-r link set r0 up
ip netns exec wsa-f sysctl -qw net.bridge.bridge-nf-call-iptables=1 net.bridge.bridge-nf-call-ip6tables=1

# The firewall rule that sends DNS answers to the filter (production uses nftables; fall back to iptables
# where the kernel lacks nftables' queue support, as in some sandboxes).
if ip netns exec wsa-f nft -f "$(dirname "$0")/../systemd/wsa-dns.nft" 2>/dev/null; then
  echo "rule: nftables"
else
  ip netns exec wsa-f iptables -I FORWARD -i br0 -p udp --sport 53 -j NFQUEUE --queue-num 0 --queue-bypass
  echo "rule: iptables (nftables queue not available here)"
fi

# The "router": a DNS server with test names
cat > "$T/hosts" <<EOF
198.51.100.1 fine.example
198.51.100.7 casino.example
198.51.100.7 www.casino.example
198.51.100.8 school-lesson.example
EOF
ip netns exec wsa-r dnsmasq --no-daemon --no-resolv --no-hosts --addn-hosts="$T/hosts" \
  --listen-address=10.9.0.1 --bind-interfaces --port=53 --log-facility=/dev/null &
MASQ_PID=$!

cat > "$T/gambling.txt" <<EOF
# test list
casino.example
school-lesson.example
EOF
cat > "$T/filter.toml" <<EOF
block_ipv4 = "10.9.0.250"
log_file = "$T/dns.jsonl"
socket = "$T/dns.sock"
heartbeat_file = "$T/heartbeat"
[[list]]
category = "gambling"
path = "$T/gambling.txt"
[[group]]
name = "Everyone"
subnets = ["0.0.0.0/0"]
block_categories = ["gambling"]
allow = ["school-lesson.example"]
EOF

ask() { ip netns exec wsa-c dig +short +time=2 +tries=2 @10.9.0.1 "$1" A | tail -1; }
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fail=1; fi; }
sleep 1

# Before the filter runs: the rule must fail open (answers pass unchanged)
check "fail-open: filter not running, answer passes" "$(ask casino.example)" "198.51.100.7"

ip netns exec wsa-f "$BIN" --config "$T/filter.toml" 2> "$T/wsa-dns.err" &
DNS_PID=$!
sleep 1

check "allowed name passes" "$(ask fine.example)" "198.51.100.1"
check "listed name is blocked" "$(ask casino.example)" "10.9.0.250"
check "subdomain is blocked" "$(ask www.casino.example)" "10.9.0.250"
check "allow list beats the category" "$(ask school-lesson.example)" "198.51.100.8"
check "lookups are logged" "$(grep -c '"name":"casino.example"' "$T/dns.jsonl")" "1"
check "block is logged with category" \
  "$(grep '"name":"casino.example"' "$T/dns.jsonl" | grep -o '"category":"[a-z]*"')" '"category":"gambling"'
check "block page lookup socket" \
  "$(echo "why 10.9.0.5 casino.example" | ip netns exec wsa-f socat - UNIX-CONNECT:"$T/dns.sock" 2>/dev/null \
     | grep -o '"blocked":true' || echo "why 10.9.0.5 casino.example" | python3 -c "
import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect('$T/dns.sock'); s.sendall(sys.stdin.read().encode()); print(s.recv(4096).decode())" \
     | grep -o '"blocked":true')" '"blocked":true'
sleep 2
check "heartbeat written" "$([ -s "$T/heartbeat" ] && echo yes)" "yes"

kill "$DNS_PID"; wait "$DNS_PID" 2>/dev/null || true; DNS_PID=
check "fail-open again after the filter stops" "$(ask casino.example)" "198.51.100.7"

if [ $fail != 0 ]; then echo "--- wsa-dns stderr"; cat "$T/wsa-dns.err"; fi
exit $fail
