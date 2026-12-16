#!/bin/bash
# End-to-end test of HTTPS inspection on the bridge (needs root; uses network namespaces):
#
#   client (10.9.0.5) ── lan [ br0 in "filter" ] wan ── router (10.9.0.1: HTTPS server)
#                                 filter m0 (10.7.0.2) ── router (10.7.0.1)   (the box's management port)
#
# The client trusts only the box's inspection CA: a page that loads proves it was inspected. The bridge has no
# address, as in production. Usage: sudo tests/e2e_inspect.sh path/to/wsa-dns
set -euo pipefail
BIN=$(readlink -f "${1:?usage: e2e_inspect.sh path/to/wsa-dns}")
T=$(mktemp -d)
NS="wsi-c wsi-f wsi-r"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  [ -n "${DNS_PID:-}" ] && kill "$DNS_PID" 2>/dev/null || true
  for n in $NS; do ip netns del "$n" 2>/dev/null || true; done
  rm -rf "$T" /etc/netns/wsi-f
}
trap cleanup EXIT
for n in $NS; do ip netns del "$n" 2>/dev/null || true; done

for n in $NS; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip link add c0 netns wsi-c type veth peer name lan netns wsi-f
ip link add r0 netns wsi-r type veth peer name wan netns wsi-f
ip link add r1 netns wsi-r type veth peer name m0 netns wsi-f
ip -n wsi-f link add br0 type bridge
ip -n wsi-f link set lan master br0
ip -n wsi-f link set wan master br0
for i in lan wan br0 m0; do ip -n wsi-f link set "$i" up; done
ip -n wsi-c addr add 10.9.0.5/24 dev c0 && ip -n wsi-c link set c0 up
ip -n wsi-r addr add 10.9.0.1/24 dev r0 && ip -n wsi-r link set r0 up
ip -n wsi-r addr add 10.7.0.1/24 dev r1 && ip -n wsi-r link set r1 up
ip -n wsi-f addr add 10.7.0.2/24 dev m0 && ip -n wsi-f route add default via 10.7.0.1
# a second address of the box's own on the LAN side (as where its management port is on the LAN): its own
# connections to the sites' network cross its own bridge, like a device's
ip link add s0 netns wsi-f type veth peer name s1 netns wsi-f
ip -n wsi-f link set s1 master br0 && ip -n wsi-f link set s1 up
ip -n wsi-f addr add 10.9.0.9/24 dev s0 && ip -n wsi-f link set s0 up
ip netns exec wsi-f sysctl -qw net.ipv4.conf.s0.arp_ignore=1  # (answers ARP for its own address only)
# the client reaches the box's own address (where blocked names point) through the router
ip -n wsi-c route add 10.7.0.0/24 via 10.9.0.1
ip netns exec wsi-r sysctl -qw net.ipv4.ip_forward=1
# the box looks up the sites' names (a warned site after Continue) in its own hosts file. As on a network whose DNS
# servers' own lookups are filtered too, the warned names give only the box's own address there: the real one is
# known only from the DNS answers the filter rewrote (warn.example) or not at all (warn2.example).
mkdir -p /etc/netns/wsi-f
printf '10.9.0.1 fine.example www.casino.example exempt.example\n10.7.0.2 warn.example warn2.example\n' \
  > /etc/netns/wsi-f/hosts
ip netns exec wsi-f sysctl -qw net.bridge.bridge-nf-call-iptables=1 net.bridge.bridge-nf-call-ip6tables=1
ip netns exec wsi-f sysctl -qw net.netfilter.nf_conntrack_acct=1 2>/dev/null || true
# as Debian and Ubuntu set it (loose reverse-path check)
ip netns exec wsi-f sysctl -qw net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.default.rp_filter=2
# the rules that send traffic to the filter (iptables where this kernel lacks nftables' queue, as in some sandboxes)
if ! ip netns exec wsi-f nft -f "$(dirname "$0")/../systemd/wsa-dns.nft" 2>/dev/null; then
  ipt() { ip netns exec wsi-f iptables "$@"; }
  first() { echo "-m conntrack --ctdir ORIGINAL -m connbytes --connbytes 0:$1 --connbytes-dir original --connbytes-mode packets"; }
  ipt -A FORWARD -m connmark --mark 0x5753 -j DROP
  ipt -A FORWARD -m mark --mark 0x5753 -j CONNMARK --set-mark 0x5753
  ipt -A FORWARD -m mark --mark 0x5753 -j DROP
  ipt -A FORWARD -i br0 -p udp --sport 53 -j NFQUEUE --queue-num 0 --queue-bypass
  # shellcheck disable=SC2046
  ipt -A FORWARD -i br0 -p tcp -m multiport --dports 443,853 $(first 9) -j NFQUEUE --queue-num 1 --queue-bypass
  # shellcheck disable=SC2046
  ipt -A FORWARD -i br0 -p udp --dport 443 $(first 3) -j NFQUEUE --queue-num 1 --queue-bypass
  echo "rules: iptables (nftables queue not available here)"
fi

# certificates: the sites' CA (the box trusts it, the client does not) and the box's inspection CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=Test sites CA" \
  -addext basicConstraints=critical,CA:TRUE -keyout "$T/sites-ca.key" -out "$T/sites-ca.pem" 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fine.example \
  -keyout "$T/site.key" -out "$T/site.csr" 2>/dev/null
printf 'subjectAltName=DNS:fine.example,DNS:www.casino.example,DNS:exempt.example,DNS:warn.example,DNS:warn3.example,DNS:warnimg.example,DNS:warnimg2.example\n' > "$T/san"
openssl x509 -req -in "$T/site.csr" -CA "$T/sites-ca.pem" -CAkey "$T/sites-ca.key" -CAcreateserial -days 2 \
  -extfile "$T/san" -out "$T/site.pem" 2>/dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/ca.key" 2>/dev/null
openssl req -new -x509 -key "$T/ca.key" -days 2 -subj "/CN=Test inspection CA" \
  -addext basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign,cRLSign \
  -out "$T/ca.pem" 2>/dev/null
cp "$T/sites-ca.pem" "$T/trust.pem"

# the router: an HTTPS server that says which page was asked for
ip netns exec wsi-r python3 -c "
import http.server, ssl
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = ('site page ' + self.path + '\n').encode()
        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
srv = http.server.ThreadingHTTPServer(('0.0.0.0', 443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain('$T/site.pem', '$T/site.key')
srv.socket = ctx.wrap_socket(srv.socket, server_side=True); srv.serve_forever()" </dev/null >/dev/null 2>&1 &
PIDS+=($!)
# the block page (on the filter box); its Continue form tells the filter, as the real one does
ip netns exec wsi-f python3 -c "
import http.server, socket
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length') or 0))
        s = socket.socket(socket.AF_UNIX); s.connect('$T/dns.sock')
        s.sendall(('continue %s %s\\n' % (self.headers.get('X-WSA-Client'), self.headers.get('Host'))).encode())
        b = ('CONTINUED ' + s.recv(200).decode().strip() + '\\n').encode()
        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        b = ('BLOCKPAGE for ' + str(self.headers.get('X-WSA-Client')) + ' ' + str(self.headers.get('X-WSA-Scheme')) + '\n').encode()
        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(('127.0.0.1', 80), H).serve_forever()" </dev/null >/dev/null 2>&1 &
PIDS+=($!)
# the block page's plain HTTP on the box's own address, as far as the revocation list goes (the real one serves the
# file the filter writes; blockpage/test_blockpage.py checks that)
cat > "$T/crl.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            b = open(sys.argv[1], "rb").read() if self.path == "/__inspect.crl" else b""
        except OSError:
            b = b""
        self.send_response(200 if b else 404); self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("10.7.0.2", 80), H).serve_forever()
PY
ip netns exec wsi-f python3 -I "$T/crl.py" "$T/inspect.crl" </dev/null >/dev/null 2>&1 &
PIDS+=($!)
# the block page service's own HTTPS inside the box (self-signed), told the device by a PROXY line first
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=Self-signed block page" \
  -keyout "$T/bp.key" -out "$T/bp.pem" 2>/dev/null
cat > "$T/bp.py" <<'PY'
import socket, ssl, sys, threading
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("127.0.0.1", 8444)); l.listen(16)
def one(c):
    try:
        line = b""
        while not line.endswith(b"\r\n") and len(line) < 108:
            line += c.recv(1)
        t = ctx.wrap_socket(c, server_side=True); t.recv(4096)
        b = ("SELFSIGNED for " + line.decode().split()[2] + "\n").encode()
        t.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + str(len(b)).encode() + b"\r\n\r\n" + b)
        t.close()
    except Exception:
        c.close()
while True:
    c, _ = l.accept()
    threading.Thread(target=one, args=(c,), daemon=True).start()
PY
ip netns exec wsi-f python3 -I "$T/bp.py" "$T/bp.pem" "$T/bp.key" </dev/null >/dev/null 2>&1 &
PIDS+=($!)
# the network's DNS server (beyond the bridge): every name is at 10.9.0.1
cat > "$T/ns.py" <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.9.0.1", 53))
while True:
    q, a = s.recvfrom(512)
    end = q.index(b"\0", 12) + 5
    s.sendto(q[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + q[12:end]
             + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + bytes([10, 9, 0, 1]), a)
PY
ip netns exec wsi-r python3 -I "$T/ns.py" </dev/null >/dev/null 2>&1 &
PIDS+=($!)
# a lookup from the client through the bridge: prints the address it got
lookup() {
  ip netns exec wsi-c python3 -I -c "
import socket, struct, sys
q = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b''.join(bytes([len(p)]) + p.encode() for p in sys.argv[1].split('.')) + b'\0\x00\x01\x00\x01'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q, ('10.9.0.1', 53))
r = s.recv(512); print('.'.join(str(b) for b in r[-4:]))" "$1" 2>/dev/null || true
}

printf 'casino.example\n' > "$T/gambling.txt"
printf 'warn.example\nwarn2.example\nwarn3.example\nwarnimg.example\nwarnimg2.example\n' > "$T/social.txt"
cat > "$T/filter.toml" <<EOF
block_ipv4 = "10.7.0.2"
log_file = "$T/dns.jsonl"
socket = "$T/dns.sock"
heartbeat_file = "$T/heartbeat"
flow_log_file = "$T/flows.jsonl"
proxy_file = "$T/proxy.json"
inspect_file = "$T/inspect.json"
assign_file = "$T/assign.json"
lan_port = "lan"
[[list]]
category = "gambling"
path = "$T/gambling.txt"
[[list]]
category = "social"
path = "$T/social.txt"
[[group]]
name = "Everyone"
subnets = ["0.0.0.0/0"]
block_categories = ["gambling", "social"]
category_actions = ["social=warn"]
deny = ["fine.example/secret"]
EOF
inspect() {
  cat > "$T/inspect.json" <<EOF
{"enabled": true, "groups": ["Everyone"], "exempt": ["exempt.example"], "built_in": true, "log_paths": true,
 "bridge": $1, "ca_cert": "$T/ca.pem", "ca_key": "$T/ca.key", "banking": "$T/none", "trust": "$T/trust.pem",
 "crl": "$T/inspect.crl"}
EOF
  touch -d "+$2 seconds" "$T/inspect.json"  # a new modification time each time
}

# GET a page from the client, trusting CA $1: prints the body ("" if it failed)
get() {
  local ca=$1 site=$2 path=$3; shift 3
  ip netns exec wsi-c curl -s --noproxy '*' --max-time 8 -H 'Accept: text/html' --cacert "$ca" --resolve "$site:443:10.9.0.1" "$@" "https://$site$path" || true
}
quic() {
  ip netns exec wsi-r timeout 3 python3 -c "import socket;s=socket.socket(2,2);s.bind(('10.9.0.1',443));print('got' if s.recv(99) else '')" > "$T/quic" 2>/dev/null &
  local rp=$!; sleep 0.5
  ip netns exec wsi-c python3 -c "import socket;s=socket.socket(2,2);[s.sendto(b'quic',('10.9.0.1',443)) for _ in range(3)]"
  wait "$rp" 2>/dev/null || true; cat "$T/quic"
}
# the test servers are up before anything is checked
for _ in $(seq 40); do
  ip netns exec wsi-f ss -Hltn | grep -q '127.0.0.1:80 ' && ip netns exec wsi-f ss -Hltn | grep -q '127.0.0.1:8444 ' \
    && ip netns exec wsi-r ss -Hltn | grep -q ':443 ' && break
  sleep 0.25
done
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fail=1; fi; }
sleep 1

inspect false 1
ip netns exec wsi-f "$BIN" --config "$T/filter.toml" 2> "$T/wsa-dns.err" &
DNS_PID=$!
sleep 2
check "bridge only: the site's own certificate" "$(get "$T/sites-ca.pem" fine.example /a)" "site page /a"

# HTTPS to the box's own address (DNS points blocked and warned names there), the group inspected (not on the
# bridge here): the page inside a certificate for the site's own name from the inspection CA
box() {
  local ca=$1 site=$2 path=$3; shift 3
  ip netns exec wsi-c curl -s --noproxy '*' --max-time 8 --cacert "$ca" --resolve "$site:443:10.7.0.2" "$@" "https://$site$path" || true
}
for _ in $(seq 20); do grep -q "HTTPS block pages on" "$T/wsa-dns.err" && break; sleep 0.5; done
check "box address: a blocked site, the block page with the inspection CA (no certificate error)" \
  "$(box "$T/ca.pem" www.casino.example /)" "BLOCKPAGE for 10.9.0.5 https"
sc=$(ip netns exec wsi-c openssl s_client -connect 10.7.0.2:443 -servername www.casino.example -CAfile "$T/ca.pem" </dev/null 2>/dev/null)
check "box address: the certificate names the site and comes from the inspection CA" \
  "$(echo "$sc" | grep -qE '^subject=.*CN ?= ?www\.casino\.example' && echo "$sc" | grep -qE '^issuer=.*Test inspection CA' \
     && echo "$sc" | grep -q 'Verify return code: 0' && echo yes)" "yes"
check "box address: a warned site, the warning page" "$(box "$T/ca.pem" warn.example /)" "BLOCKPAGE for 10.9.0.5 https"
check "DNS through the bridge: a warned name is answered with the box's address" "$(lookup warn.example)" "10.7.0.2"
check "Continue, pressed on the warning page" \
  "$(box "$T/ca.pem" warn.example /__continue -X POST -d site=warn.example | grep -c '"ok":true' | tr -d ' ')" "1"
check "after Continue, a new connection to the box's address: the real site, under the inspection CA" \
  "$(box "$T/ca.pem" warn.example /after)" "site page /after"
cont=$(ip netns exec wsi-f python3 -I -c "
import socket, sys; s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(b'continue 10.9.0.5 warn2.example\n')
print(s.recv(200).decode().strip())" "$T/dns.sock")
check "Continue for a site whose real address is not known here" "$(echo "$cont" | grep -c '"ok":true' | tr -d ' ')" "1"
check "... a page saying it could not be reached, under the inspection CA (never the self-signed certificate)" \
  "$(box "$T/ca.pem" warn2.example / | grep -c 'could not be reached' | tr -d ' ')" "1"
check "box address: an exempt site is passed on to the block page service, told the device" \
  "$(ip netns exec wsi-c curl -s --noproxy "*" --max-time 8 -k --resolve exempt.example:443:10.7.0.2 https://exempt.example/ || true)" "SELFSIGNED for 10.9.0.5"
check "box address: no site name (by address), passed on" \
  "$(ip netns exec wsi-c curl -s --noproxy "*" --max-time 8 -k https://10.7.0.2/ || true)" "SELFSIGNED for 10.9.0.5"
check "the box's own lookups across its own bridge are never changed" \
  "$(ip netns exec wsi-f python3 -I -c "
import socket, sys
q = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x06casino\x07example\x00\x00\x01\x00\x01'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.bind(('10.9.0.9', 0)); s.sendto(q, ('10.9.0.1', 53))
r = s.recv(512); print('.'.join(str(b) for b in r[-4:]))" 2>/dev/null || true)" "10.9.0.1"
check "the box's own connection to a blocked site across its own bridge goes through" \
  "$(ip netns exec wsi-f curl -s --noproxy '*' --max-time 8 --interface 10.9.0.9 --cacert "$T/sites-ca.pem" \
     --resolve www.casino.example:443:10.9.0.1 https://www.casino.example/own || true)" "site page /own"
check "box address: shown pages are logged" \
  "$(grep '"how":"blockpage"' "$T/flows.jsonl" | grep -c '"sni":"www.casino.example"' | sed 's/^[1-9][0-9]*$/yes/')" "yes"

inspect true 2
for _ in $(seq 20); do grep -q "inspection on the bridge (LAN" "$T/wsa-dns.err" && break; sleep 0.5; done
check "rules loaded" "$(ip netns exec wsi-f nft list table inet wsa_inspect >/dev/null 2>&1 && echo yes)" "yes"
check "inspected: the page loads with the box's certificate" "$(get "$T/ca.pem" fine.example /a)" "site page /a"
check "inspected again (keep going)" "$(get "$T/ca.pem" fine.example /b?x=1)" "site page /b?x=1"
# revocation: the site certificate says where its CA's revocation list is, and a client that insists on checking
# (as Windows' own curl does) fetches it from the box and accepts the certificate
ip netns exec wsi-c timeout 8 openssl s_client -connect 10.9.0.1:443 -servername fine.example </dev/null 2>/dev/null \
  | openssl x509 > "$T/leaf.pem" 2>/dev/null || true
check "revocation: the site certificate names the box's list" \
  "$(openssl x509 -in "$T/leaf.pem" -noout -ext crlDistributionPoints 2>/dev/null | grep -o 'URI:.*' | tr -d ' ')" \
  "URI:http://10.7.0.2/__inspect.crl"
check "revocation: a strict check without the list fails" \
  "$(openssl verify -crl_check -CAfile "$T/ca.pem" "$T/leaf.pem" 2>&1 | grep -c 'unable to get certificate CRL')" "1"
check "revocation: a strict client fetches the list from the box and accepts the certificate" \
  "$(ip netns exec wsi-c env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY timeout 10 openssl verify -crl_check -crl_download -CAfile "$T/ca.pem" "$T/leaf.pem" 2>&1 | tail -1)" \
  "$T/leaf.pem: OK"
check "the site's own certificate is no longer seen" "$(get "$T/sites-ca.pem" fine.example /a)" ""
# certificate rejections: only a client that got our certificate and turned it down counts
rej() { grep '"action":"untrusted"' "$T/flows.jsonl" 2>/dev/null | grep "\"sni\":\"$1\"" | grep -o '"certainty":"[a-z]*"' | sort -u | tr -d '\n' || true; }
# a client that hangs up as soon as our certificate arrives (a pinned app giving up)
hangup() {
  ip netns exec wsi-c python3 -I - "$1" "${2:-10.9.0.1}" <<'PY' || true
import socket, ssl, sys
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
i, o = ssl.MemoryBIO(), ssl.MemoryBIO(); t = ctx.wrap_bio(i, o, server_hostname=sys.argv[1])
try: t.do_handshake()
except ssl.SSLWantReadError: pass
s = socket.create_connection((sys.argv[2], 443), timeout=5); s.sendall(o.read())
try: s.recv(4096)          # our ServerHello and certificate
except OSError: pass
s.close()
PY
}
# a client that trusts us, finishes the handshake and then just closes (a tab closed, a cancelled prefetch)
closes() {
  ip netns exec wsi-c python3 -I - "$1" "$T/ca.pem" <<'PY' || true
import socket, ssl, sys
ctx = ssl.create_default_context(cafile=sys.argv[2])
with socket.create_connection(("10.9.0.1", 443), timeout=5) as s, ctx.wrap_socket(s, server_hostname=sys.argv[1]):
    pass
PY
}
get "$T/sites-ca.pem" fine.example /r > /dev/null
hangup hangup.example
closes fine.example
ip netns exec wsi-c curl -s --noproxy '*' --max-time 6 --cacert "$T/sites-ca.pem" \
  --resolve down.example:443:10.9.0.77 https://down.example/ > /dev/null || true
get "$T/sites-ca.pem" exempt.example /x > /dev/null
sleep 2
check "rejected: a client that does not trust our CA, certain, with its alert" "$(rej fine.example)$(grep '"action":"untrusted"' "$T/flows.jsonl" | grep -c 'sent unknown_ca after our certificate' | sed 's/^[1-9][0-9]*$/+alert/')" '"certainty":"certain"+alert'
check "rejected: a client hanging up after our certificate is likely" "$(rej hangup.example)" '"certainty":"likely"'
check "not counted: the site cannot be reached (our certificate never shown)" "$(rej down.example)" ""
check "not counted: a client closing after a finished handshake" "$(grep '"action":"untrusted"' "$T/flows.jsonl" | grep -c '"certainty":"likely"' | tr -d ' ')" "1"
check "not counted: a site that is not inspected" "$(rej exempt.example)" ""
check "a page address on the block list: block page over HTTPS" \
  "$(get "$T/ca.pem" fine.example /secret/x)" "BLOCKPAGE for 10.9.0.5 https"
check "a blocked site: block page over HTTPS" "$(get "$T/ca.pem" www.casino.example /)" "BLOCKPAGE for 10.9.0.5 https"
# inline (inspection on the bridge running): a warned site is warned inside the connection to the real site
check "inline: DNS gives a warned name its real address" "$(lookup warn3.example)" "10.9.0.1"
check "inline: the warning page inside the connection to the real site" "$(get "$T/ca.pem" warn3.example /)" \
  "BLOCKPAGE for 10.9.0.5 https"
check "inline: Continue, pressed on the warning page" \
  "$(get "$T/ca.pem" warn3.example /__continue -X POST -d site=warn3.example | grep -c '"ok":true' | tr -d ' ')" "1"
check "inline: at once after Continue, the real site under the inspection CA (no wait, no new lookup)" \
  "$(get "$T/ca.pem" warn3.example /now)" "site page /now"
# a continued page's parts on other warned sites (Pinterest's images on pinimg.com): let through for the rest of
# its pass (the browser sent back to the same address); never from a page without one, never a blocked site
img() { get "$T/ca.pem" "$1" "$2" -H "Sec-Fetch-Dest: ${4:-image}" -H "$3" "${@:5}"; }
check "a warned site's image from a page with no pass: a short refusal, not the page" \
  "$(img warnimg.example /a.png 'Referer: https://fine.example/' | grep -c 'is blocked here' | tr -d ' ')" "1"
check "a blocked site's image from a continued page: still refused" \
  "$(img www.casino.example /c.png 'Referer: https://warn3.example/' | grep -c 'is blocked here' | tr -d ' ')" "1"
check "a warned site's image from a continued page: sent back to the same address" \
  "$(img warnimg.example /p.png 'Referer: https://warn3.example/x' image -o /dev/null -w '%{http_code} %{redirect_url}')" \
  "307 https://warnimg.example/p.png"
check "... which now opens the real site" "$(img warnimg.example /p.png 'Referer: https://warn3.example/x')" "site page /p.png"
check "a second warned site, a fetch named by Origin: through after one redirect" \
  "$(img warnimg2.example /q 'Origin: https://warn3.example' empty -L)" "site page /q"
check "both logged as continued from the page" \
  "$(grep '"how":"page"' "$T/flows.jsonl" | grep -c '"from":"warn3.example"' | tr -d ' ')" "2"
check "inline: a blocked name still gets the block page's address" "$(lookup www.casino.example)" "10.7.0.2"
check "box address with inspection on the bridge too: the block page with the inspection CA" \
  "$(box "$T/ca.pem" www.casino.example /)" "BLOCKPAGE for 10.9.0.5 https"
check "an exempt site is passed on unopened" "$(get "$T/sites-ca.pem" exempt.example /e)" "site page /e"
check "QUIC from an inspected device is dropped" "$(quic)" ""
ip -n wsi-c route add 169.254.0.0/16 dev c0
ip netns exec wsi-c timeout 4 python3 -c "import socket;socket.create_connection(('169.254.87.3',443),timeout=3)" 2>/dev/null || true
check "the bridge answers no ARP (stays invisible)" \
  "$(ip -n wsi-c neigh show 169.254.87.3 | grep -cE 'REACHABLE|STALE|DELAY' | tr -d ' ')" "0"
check "pages are logged with their address" \
  "$(grep '"proto":"https"' "$T/flows.jsonl" | grep -c '"path":"/b?x=1"')" "1"
check "blocks are logged" "$(grep '"sni":"www.casino.example"' "$T/flows.jsonl" | grep -c '"action":"block"' | tr -d ' ' | sed 's/^[1-9][0-9]*$/yes/')" "yes"

inspect false 3
for _ in $(seq 20); do grep -q "inspection on the bridge off" "$T/wsa-dns.err" && break; sleep 0.5; done
check "turned off: rules removed" "$(ip netns exec wsi-f nft list table inet wsa_inspect >/dev/null 2>&1 && echo yes || echo no)" "no"
check "turned off: the site's own certificate again" "$(get "$T/sites-ca.pem" fine.example /a)" "site page /a"
check "turned off: the private address is gone" "$(ip -n wsi-f -o addr show dev br0 | grep -c 169.254.87.3 | tr -d ' ')" "0"

inspect true 4
for _ in $(seq 20); do [ "$(grep -c "inspection on the bridge (LAN" "$T/wsa-dns.err")" = 2 ] && break; sleep 0.5; done
check "on again" "$(get "$T/ca.pem" fine.example /c)" "site page /c"
kill "$DNS_PID"; wait "$DNS_PID" 2>/dev/null || true; DNS_PID=
check "filter stopped: rules removed (fail-open)" \
  "$(ip netns exec wsi-f nft list table inet wsa_inspect >/dev/null 2>&1 && echo yes || echo no)" "no"
check "filter stopped: sites work as before" "$(get "$T/sites-ca.pem" fine.example /d)" "site page /d"

if [ $fail != 0 ]; then
  echo "--- wsa-dns stderr"; cat "$T/wsa-dns.err"
  echo "--- diagnostics (inspection on again)"
  ip netns exec wsi-f "$BIN" --config "$T/filter.toml" 2> "$T/wsa-dns2.err" &
  DNS_PID=$!
  for _ in $(seq 20); do grep -q "inspection on the bridge (LAN" "$T/wsa-dns2.err" && break; sleep 0.5; done
  ip netns exec wsi-f nft insert rule bridge wsa_inspect pre meta nftrace set 1
  ip netns exec wsi-f nft add table inet wsi_trace
  ip netns exec wsi-f nft add chain inet wsi_trace raw '{ type filter hook prerouting priority -400; }'
  ip netns exec wsi-f nft add rule inet wsi_trace raw tcp dport '{ 443, 15443 }' meta nftrace set 1
  ip netns exec wsi-f nft add chain inet wsi_trace out '{ type filter hook output priority -400; }'
  ip netns exec wsi-f nft add rule inet wsi_trace out tcp sport '{ 443, 15443 }' meta nftrace set 1
  ip netns exec wsi-f timeout 12 nft monitor trace > "$T/trace" 2>&1 &
  sleep 1
  get "$T/ca.pem" fine.example /diag; get "$T/ca.pem" fine.example /diag2
  sleep 1; echo "--- trace"; grep -v "^$" "$T/trace" | head -80
  uname -r; ip netns exec wsi-f sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.br0.rp_filter net.ipv4.conf.default.rp_filter
  ip netns exec wsi-f nft list ruleset; ip -n wsi-f rule; ip -n wsi-f route show table all | grep -v "^local\|^broadcast\|fe80\|ff00"
  ip -n wsi-f neigh; ip netns exec wsi-f ss -tan; ip netns exec wsi-f nstat -az 2>/dev/null | grep -E "Tcp(Passive|OutRsts|InSegs|OutSegs)|InNoRoutes|InAddrErrors|InDiscards|OutNoRoutes|ListenDrops"
  cat "$T/wsa-dns2.err"
fi
exit $fail
