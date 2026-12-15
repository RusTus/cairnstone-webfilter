#!/bin/bash
# End-to-end filter test on a simulated network (needs root; uses network namespaces):
#
#   client (10.9.0.5) ── [ br0 in "filter" ] ── router (10.9.0.1: dnsmasq DNS server, TLS web server)
#
# The client asks the router for names (the answers cross the filter's bridge, where wsa-dns rewrites them)
# and opens HTTPS connections (checked by the site name in the TLS handshake).
# Usage: sudo tests/e2e_dns.sh path/to/wsa-dns
set -euo pipefail
BIN=$(readlink -f "${1:?usage: e2e_dns.sh path/to/wsa-dns}")
T=$(mktemp -d)
NS="wsa-c wsa-f wsa-r"
cleanup() {
  [ -n "${DNS_PID:-}" ] && kill "$DNS_PID" 2>/dev/null || true
  [ -n "${MASQ_PID:-}" ] && kill "$MASQ_PID" 2>/dev/null || true
  [ -n "${TLS_PID:-}" ] && kill "$TLS_PID" 2>/dev/null || true
  [ -n "${ECHO_PID:-}" ] && kill "$ECHO_PID" 2>/dev/null || true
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
# an internet address too (TEST-NET-1): apps are only detected on connections to the internet, never to internal ones
ip -n wsa-c addr add 192.0.2.5/24 dev c0
ip -n wsa-r addr add 192.0.2.1/24 dev r0
ip netns exec wsa-f sysctl -qw net.bridge.bridge-nf-call-iptables=1 net.bridge.bridge-nf-call-ip6tables=1
ip netns exec wsa-f sysctl -qw net.netfilter.nf_conntrack_acct=1 2>/dev/null || true
# forget finished connections quickly, so their usage is reported within the test
ip netns exec wsa-f sysctl -qw net.netfilter.nf_conntrack_tcp_timeout_time_wait=1 \
  net.netfilter.nf_conntrack_tcp_timeout_close=1 net.netfilter.nf_conntrack_tcp_timeout_fin_wait=1 \
  net.netfilter.nf_conntrack_tcp_timeout_last_ack=1 net.netfilter.nf_conntrack_tcp_timeout_close_wait=1 \
  2>/dev/null || true

# The firewall rules that send traffic to the filter (production uses nftables; fall back to iptables
# where the kernel lacks nftables' queue support, as in some sandboxes).
if ip netns exec wsa-f nft -f "$(dirname "$0")/../systemd/wsa-dns.nft" 2>/dev/null; then
  echo "rules: nftables"
else
  ipt() { ip netns exec wsa-f iptables "$@"; }
  first() { echo "-m conntrack --ctdir ORIGINAL -m connbytes --connbytes 0:$1 --connbytes-dir original --connbytes-mode packets"; }
  ipt -A FORWARD -m connmark --mark 0x5753 -j DROP
  ipt -A FORWARD -m mark --mark 0x5753 -j CONNMARK --set-mark 0x5753
  ipt -A FORWARD -m mark --mark 0x5753 -j DROP
  ipt -A FORWARD -i br0 -p udp --sport 53 -j NFQUEUE --queue-num 0 --queue-bypass
  # shellcheck disable=SC2046
  ipt -A FORWARD -i br0 -p tcp -m multiport --dports 443,853 $(first 9) -j NFQUEUE --queue-num 1 --queue-bypass
  # shellcheck disable=SC2046
  ipt -A FORWARD -i br0 -p udp --dport 443 $(first 3) -j NFQUEUE --queue-num 1 --queue-bypass
  # shellcheck disable=SC2046
  ipt -A FORWARD -i br0 -p tcp -m multiport ! --dports 80,443,853 $(first 4) -j NFQUEUE --queue-num 1 --queue-bypass
  # shellcheck disable=SC2046
  ipt -A FORWARD -i br0 -p udp -m multiport ! --dports 53,123,443 $(first 2) -j NFQUEUE --queue-num 1 --queue-bypass
  echo "rules: iptables (nftables queue not available here)"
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

# The "router" also serves HTTPS (any name; the client skips certificate checks - only the name matters)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test -keyout "$T/key.pem" -out "$T/cert.pem" 2>/dev/null
ip netns exec wsa-r python3 -c "
import http.server, ssl
srv = http.server.ThreadingHTTPServer(('10.9.0.1', 443), http.server.SimpleHTTPRequestHandler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain('$T/cert.pem', '$T/key.pem')
srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False); srv.serve_forever()" </dev/null >/dev/null 2>&1 &
TLS_PID=$!
# ...and echoes back whatever is sent to two other ports (6881: BitTorrent's usual one, 2222: anything else)
ip netns exec wsa-r python3 -c "
import socketserver, threading
class E(socketserver.BaseRequestHandler):
    def handle(self):
        d = self.request.recv(4096)
        if d: self.request.sendall(d)
socketserver.ThreadingTCPServer.allow_reuse_address = True
for p in (6881, 2222):
    threading.Thread(target=socketserver.ThreadingTCPServer(('', p), E).serve_forever).start()" </dev/null >/dev/null 2>&1 &
ECHO_PID=$!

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
flow_log_file = "$T/flows.jsonl"
lan_port = "lan"
apps_file = "$(readlink -f "$(dirname "$0")/../dnsfilter/apps.json")"
apps_local = "$T/apps-local.json"
[[list]]
category = "gambling"
path = "$T/gambling.txt"
[[group]]
name = "Everyone"
subnets = ["0.0.0.0/0"]
block_categories = ["gambling", "app:bittorrent", "app:vnc"]
allow = ["school-lesson.example"]
EOF

# HTTPS from the client: prints the HTTP status ("000" if the connection failed)
https() { ip netns exec wsa-c curl -sk --noproxy '*' --max-time 5 --resolve "$1:443:10.9.0.1" -o /dev/null -w '%{http_code}' \
  "https://$1/" || true; }
# a QUIC-like UDP packet to port 443: did the router get it?
quic() {
  ip netns exec wsa-r timeout 3 python3 -c "import socket;s=socket.socket(2,2);s.bind(('10.9.0.1',443));print('got' if s.recv(99) else '')" > "$T/quic" 2>/dev/null &
  local rp=$!; sleep 0.5
  ip netns exec wsa-c python3 -c "import socket;s=socket.socket(2,2);[s.sendto(b'quic',('10.9.0.1',443)) for _ in range(3)]"
  wait "$rp" 2>/dev/null || true; cat "$T/quic"
}
# send bytes over TCP to the internet address (or to $3) and say what came back: "reply", "reset" or "nothing"
talk() {
  ip netns exec wsa-c python3 -c "
import socket, sys
s = socket.create_connection(('${3:-192.0.2.1}', $1), timeout=3)
try:
    s.sendall(bytes.fromhex('$2')); print('reply' if s.recv(99) else 'reset')
except ConnectionResetError: print('reset')
except socket.timeout: print('nothing')" 2>/dev/null || echo "reset"
}
BT_HELLO="13$(printf 'BitTorrent protocol' | od -An -tx1 | tr -d ' \n')0000000000000000"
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

check "HTTPS to an allowed site works" "$(https fine.example)" "200"
start=$(date +%s)
check "HTTPS to a listed site is blocked (by its TLS name)" "$(https www.casino.example)" "000"
check "blocked HTTPS fails at once (TCP reset, no timeout)" "$([ $(( $(date +%s) - start )) -le 2 ] && echo yes)" "yes"
check "HTTPS to an allow-listed name works" "$(https school-lesson.example)" "200"
check "DNS-over-HTTPS server is blocked" "$(https dns.google)" "000"
check "QUIC is blocked" "$(quic)" ""
check "other TCP passes (not an app)" "$(talk 2222 '68656c6c6f')" "reply"
check "BitTorrent greeting on a non-standard port is stopped" "$(talk 2222 "$BT_HELLO")" "reset"
check "app block is logged with how it was recognised" \
  "$(grep '"app":"bittorrent"' "$T/flows.jsonl" | grep -o '"how":"greeting"' | head -1)" '"how":"greeting"'
check "VNC viewer's version line is stopped" "$(talk 2222 '524642203030332e3030380a')" "reset"
check "port alone is not used unless turned on" "$(talk 6881 '68656c6c6f')" "reply"
check "...but not to an internal address (another site, a server in the building)" "$(talk 2222 "$BT_HELLO" 10.9.0.1)" "reply"
check "connections are logged" \
  "$(grep '"sni":"fine.example"' "$T/flows.jsonl" | grep -o '"action":"allow"' | head -1)" '"action":"allow"'
check "blocked connection is logged with category" \
  "$(grep '"sni":"www.casino.example"' "$T/flows.jsonl" | grep -o '"category":"gambling"' | head -1)" \
  '"category":"gambling"'
# the kernel reports ended connections when its connection table clean-up runs (up to about a minute)
usage() { grep '"action":"end"' "$T/flows.jsonl" | grep '"sni":"fine.example"' | grep -o '"bytes_down":[1-9]' | head -1; }
for _ in $(seq 75); do [ -n "$(usage)" ] && break; sleep 1; done
check "usage (bytes) logged when a connection ends" "$([ -n "$(usage)" ] && echo yes)" "yes"
check "heartbeat written" "$([ -s "$T/heartbeat" ] && echo yes)" "yes"

kill "$DNS_PID"; wait "$DNS_PID" 2>/dev/null || true; DNS_PID=
check "fail-open again after the filter stops" "$(ask casino.example)" "198.51.100.7"
check "HTTPS fail-open after the filter stops" "$(https www.casino.example)" "200"

if [ $fail != 0 ]; then echo "--- wsa-dns stderr"; cat "$T/wsa-dns.err"; fi
exit $fail
