#!/bin/bash
# Runs inside the test box of tests/test_install.sh, after install.sh. Simulated network (network namespaces):
#
#   client (10.9.0.5) ── lan1 ─[ br0 on the box ]─ wan1 ── upstream (10.9.0.1: DNS server)
#
# Usage: install_checks.sh first|again
# shellcheck disable=SC2034  # (some variables are only read inside the check strings)
set -uo pipefail
STAGE=${1:?first|again}
fails=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
dig_c() { ip netns exec client dig +short +time=2 +tries=2 @10.9.0.1 "$1" A | tail -1; }
block_ip=$(sed -n 's/^block_ipv4 *= *"\(.*\)"/\1/p' /etc/wsa/filter.toml | head -1)

for u in wsa-dns wsa-blockpage wsa-guard wsa-web wsa-sense wsa-identify; do
  check "$u is running" "systemctl is-active -q $u"
done
# (after an update the filter takes port 443 a few seconds after the old block page service lets it go)
for _ in $(seq 15); do ss -Hltnp 'sport = :443' | grep -q wsa-dns && break; sleep 1; done
check "HTTPS block pages: the filter answers port 443" \
  "ss -Hltnp 'sport = :443' | grep -q wsa-dns && ! ss -Hltnp 'sport = :443' | grep -q python"
if journalctl --no-pager -u wsa-blockpage 2>/dev/null | tail -20 | grep -q 'no certificate at /run/credentials'; then
  # (a container without systemd credentials: the block page service has no certificate here, so no HTTPS at all)
  echo "skip HTTPS block pages through the block page service (no service credentials in this container)"
else
  check "HTTPS block pages: the block page service's own HTTPS only inside the box (8444)" \
    "ss -Hltn 'sport = :8444' | grep -q '127.0.0.1:8444'"
  check "HTTPS block pages: a device that is not inspected still gets the block page's own certificate" \
    "echo | timeout 5 openssl s_client -connect $block_ip:443 -servername games.example 2>/dev/null | grep -q 'subject=.*CN *= *'"
fi
check "the block page's certificate names the box's address ($block_ip)" \
  "openssl x509 -in /etc/wsa/blockpage.pem -noout -ext subjectAltName | grep -qw \"IP Address:$block_ip\""
check "boot does not wait for the bridge to be online" \
  "systemctl cat systemd-networkd-wait-online.service | grep -q '^ExecStart=/bin/true'"
check "wsa-lists.timer is on" "systemctl is-enabled -q wsa-lists.timer"
check "wsa-netcheck.timer is on" "systemctl is-enabled -q wsa-netcheck.timer"
check "gateway on a stick installed but off (no rules, not enabled)" "[ -f /etc/systemd/system/wsa-gateway.service ] && [ ! -e /etc/wsa/gateway.nft ] && ! systemctl is-enabled -q wsa-gateway.service"
check "intrusion detection installed but off (Debian's own suricata.service masked)" \
  "[ \"\$(systemctl is-enabled suricata.service 2>&1)\" = masked ] && ! systemctl is-active -q wsa-ids"
check "virus scanning installed but off (ClamAV not running)" \
  "dpkg -s clamav-daemon >/dev/null && ! systemctl is-active -q clamav-daemon clamav-freshclam && ! systemctl is-enabled -q clamav-freshclam"
check "disk health tool installed, its background checks off" \
  "command -v smartctl >/dev/null && ! systemctl is-active -q smartmontools smartd"
check "the box's own screen: on for tty1, login prompt there masked, Terminus fonts and ping installed" \
  "systemctl is-enabled -q wsa-console && [ \"\$(systemctl is-enabled getty@tty1.service 2>&1)\" = masked ] && [ -e /usr/share/consolefonts/Lat15-Terminus24x12.psf.gz ] && command -v setfont ping >/dev/null"
check "port names kept by hardware address (runs again without change)" \
  "/usr/local/sbin/wsa-system pin-ports | python3 -c 'import json,sys; assert json.load(sys.stdin)[\"pinned\"] == []'"
console_status=$(cd /usr/local/lib/wsa/web && WSA_SYSTEMCTL=systemctl /usr/local/lib/wsa/venv/bin/python3 -I -c '
import json, sys
sys.path.insert(0, "/usr/local/lib/wsa/web")
from wsaweb import console
s = console.Source().status()
print(json.dumps({"urls": s["urls"], "fp": len(s["fingerprint"]), "running": s["filter"].get("running"), "iface": s["mgmt"].get("iface")}))' 2>&1)
check "the screen reads the box: web address, certificate, filter running ($console_status)" \
  "echo \"\$console_status\" | grep -q '\"urls\": \[\"https://' && echo \"\$console_status\" | grep -q '\"fp\": 95' && echo \"\$console_status\" | grep -q '\"running\": true'"
if [ "$STAGE" = first ]; then
  wsa-console off
  check "wsa-console off: a plain login prompt on tty1 again, kept through updates" \
    "[ -e /etc/wsa/console-off ] && ! systemctl is-enabled -q wsa-console && [ \"\$(systemctl is-enabled getty@tty1.service 2>&1)\" != masked ]"
  wsa-console on
  check "wsa-console on: back" "[ ! -e /etc/wsa/console-off ] && systemctl is-enabled -q wsa-console"
fi
check "hardware not probed or enabled (VM guard config)" "! grep -Eq '^ *enabled *= *true' /etc/wsa/guard.toml"
check "the web UI's Python packages agree (no h11/httpcore conflict)" \
  "! /usr/local/lib/wsa/venv/bin/pip check 2>&1 | grep -Eqi 'h11|httpcore|anthropic'"
rep=$(wsa-report 2>&1)
check "diagnostic report runs and has every section" "( for s in Version Hardware 'Network ports' Services Filtering \
  'Memory and disk'; do printf '%s' \"\$rep\" | grep -q \"== \$s ==\" || exit 1; done )"
check "diagnostic report: no MAC addresses" "! printf '%s' \"\$rep\" | grep -Eq '([0-9a-f]{2}:){5}[0-9a-f]{2}'"
check "diagnostic report: says what hardware it is" "wsa-report --hardware | python3 -c 'import json,sys; assert json.load(sys.stdin)[\"kind\"]'"
check "settings helper installed (time, network)" "/usr/local/sbin/wsa-system --help >/dev/null"
check "directory library for the web interface (Settings, Directory)" "/usr/local/lib/wsa/venv/bin/python3 -I -c 'import ldap3'"
check "block page texts in every language installed" "python3 -I -c 'import json; d = json.load(open(\"/usr/local/lib/wsa/blockpage-texts.json\")); assert {\"en\", \"de\", \"es\"} <= set(d)'"
check "the block address is the management address" "[ -n '$block_ip' ] && ip -4 -o addr | grep -q ' $block_ip/'"

if [ "$STAGE" = first ]; then
  ip netns add upstream
  ip netns add client
  ip link add wan1 type veth peer name r0 netns upstream
  ip link add lan1 type veth peer name c0 netns client
  ip -n upstream addr add 10.9.0.1/24 dev r0
  ip -n client addr add 10.9.0.5/24 dev c0
  for n in upstream client; do ip -n "$n" link set lo up; done
  ip -n upstream link set r0 up
  ip -n client link set c0 up
  ip netns exec upstream dnsmasq --no-resolv --no-hosts --bind-interfaces --listen-address=10.9.0.1 \
    --address=/allowed.example/10.9.0.80 --address=/blocked.example/10.9.0.81 --pid-file=/run/test-dnsmasq.pid
  # (udev in a container hears nothing about ports made after it started; on a real box it does. networkd
  # waits for udev before it configures a port.)
  udevadm trigger --subsystem-match=net --action=add && udevadm settle
  check "the ports are not bridged yet (install never touches the network)" "[ ! -d /sys/class/net/br0 ]"
  # (the two virtual ports share no network, so the loop check has nothing to find; it needs real hardware)
  WSA_SKIP_LOOPCHECK=1 wsa-bridge apply wan1 lan1 >/tmp/apply.out 2>&1
  check "wsa-bridge apply" "grep -q 'wsa-bridge confirm' /tmp/apply.out"
  for _ in $(seq 1 20); do [ -d /sys/class/net/br0/brif/lan1 ] && [ -d /sys/class/net/br0/brif/wan1 ] && break; sleep 0.5; done
  check "wan1 and lan1 are in br0" "[ -d /sys/class/net/br0/brif/lan1 ] && [ -d /sys/class/net/br0/brif/wan1 ]"
  st=$(wsa-bridge status)  # (not piped into grep -q: with pipefail an early exit counts as a failure)
  check "it waits for confirmation" "[[ \"\$st\" == *'WAITING FOR CONFIRMATION'* ]]"
  wsa-bridge confirm >/dev/null
  st=$(wsa-bridge status)
  check "confirmed" "[[ \"\$st\" != *WAITING* ]] && grep -q confirmed=yes /etc/wsa/bridge"
  check "status says confirmed and shows the bridge's roles" \
    "[[ \"\$st\" == *'Confirmed'* && \"\$st\" == *'WAN (to the router): wan1, LAN (to the network): lan1'* ]]"
  wsa-bridge swap >/dev/null
  check "wsa-bridge swap: the other port is LAN, still confirmed, bridge untouched" \
    "grep -qx lan=wan1 /etc/wsa/bridge && grep -qx wan=lan1 /etc/wsa/bridge && grep -q confirmed=yes /etc/wsa/bridge && [ -d /sys/class/net/br0/brif/lan1 ]"
  wsa-bridge swap >/dev/null
  check "wsa-bridge swap back" "grep -qx lan=lan1 /etc/wsa/bridge && grep -qx wan=wan1 /etc/wsa/bridge"
  for _ in $(seq 1 30); do [ "$(dig_c allowed.example)" = 10.9.0.80 ] && break; sleep 1; done
fi

check "a client reaches the upstream DNS through the bridge" "[ \"\$(dig_c allowed.example)\" = 10.9.0.80 ]"

# the web interface: a sudo-group account signs in and blocks a site for everyone
if [ "$STAGE" = first ]; then
  id tester >/dev/null 2>&1 || useradd -m -G sudo tester
  pw=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
  echo "tester:$pw" | chpasswd
  id deskuser >/dev/null 2>&1 || useradd -m -G wsa-viewer deskuser  # help desk (read only)
  echo "deskuser:$pw" | chpasswd
  echo "$pw" > /root/tester.pw
fi
web=$(python3 - "$block_ip" "$(cat /root/tester.pw)" "$STAGE" <<'EOF'
import http.cookiejar, json, ssl, sys, urllib.request
ip, pw, stage = sys.argv[1:]
# the box's own self-signed certificate is the only one trusted here (verification stays on)
ctx = ssl.create_default_context(cafile="/etc/wsa/web.pem")
op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                 urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
base = f"https://{ip}:8443"
def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(req, timeout=20) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, {}
out = []
with op.open(base + "/", timeout=20) as r:
    out.append("page" if r.status == 200 and b"<html" in r.read().lower() else "nopage")
out.append("badpw-refused" if call("POST", "/api/auth/login", {"username": "tester", "password": "wrong"})[0] in (401, 403) else "badpw-accepted")
st, _ = call("POST", "/api/auth/login", {"username": "tester", "password": pw})
out.append("login" if st == 200 else f"login-{st}")
st, p = call("GET", "/api/policy")
if stage == "first" and st == 200:
    # a new box starts in Audit only; the admin switches to Block before blocking anything
    out.append("starts-audit" if p.get("mode") == "audit" else f"starts-{p.get('mode')}")
    out.append("block-mode" if call("PUT", "/api/policy/mode", {"mode": "block"})[0] == 200 else "no-block-mode")
    st, p = call("GET", "/api/policy")
    g = p["groups"][0]
    g["deny"] = sorted(set(g["deny"]) | {"blocked.example"})
    st, _ = call("PUT", "/api/policy", {"version": p["version"], "groups": p["groups"]})
    out.append("saved" if st == 200 else f"save-{st}")
elif st == 200:
    out.append("kept" if "blocked.example" in p["groups"][0]["deny"] else "lost")
# a help desk account (group wsa-viewer) signs in and can look, but not change anything
op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                 urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
st1, _ = call("POST", "/api/auth/login", {"username": "deskuser", "password": pw})
st2, p2 = call("GET", "/api/policy")
st3, _ = call("PUT", "/api/policy", {"version": p2.get("version"), "groups": p2.get("groups")})
out.append("viewer-ro" if (st1, st2, st3) == (200, 200, 403) else f"viewer-{st1}-{st2}-{st3}")
print(" ".join(out))
EOF
)
check "web interface: page served over HTTPS with the box's certificate" "[[ ' $web ' == *' page '* ]]"
check "web interface: a wrong password is refused" "[[ ' $web ' == *' badpw-refused '* ]]"
check "web interface: a sudo-group account signs in (PAM)" "[[ ' $web ' == *' login '* ]]"
check "web interface: a help desk account (wsa-viewer) can look but not change" "[[ ' $web ' == *' viewer-ro '* ]]"
if [ "$STAGE" = first ]; then
  check "a new box starts in Audit only (nothing blocked until the admin chooses)" "[[ ' $web ' == *' starts-audit '* ]]"
  check "web interface: the admin switches to Block" "[[ ' $web ' == *' block-mode '* ]]"
  check "web interface: a blocked site is saved" "[[ ' $web ' == *' saved '* ]]"
else
  check "the update kept the settings" "[[ ' $web ' == *' kept '* ]]"
fi

for _ in $(seq 1 20); do [ "$(dig_c blocked.example)" = "$block_ip" ] && break; sleep 0.5; done
check "the blocked site is answered with the block page's address" "[ \"\$(dig_c blocked.example)\" = '$block_ip' ]"
why=$(python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect("/run/wsa/dns.sock"); s.sendall(b"explain 10.9.0.5 www.blocked.example\n"); print(s.makefile().readline())' 2>&1 || true)
check "Why?: the filter explains the block step by step (Always block, entry blocked.example)" \
  "printf '%s' '$why' | python3 -c 'import json,sys; d=json.load(sys.stdin); s=d[\"steps\"][-1]; assert d[\"verdict\"]==\"block\" and s[\"step\"]==\"deny\" and s[\"entry\"]==\"blocked.example\", d'"
check "other sites are untouched" "[ \"\$(dig_c allowed.example)\" = 10.9.0.80 ]"
check "the lookup is in the activity log" "grep -q blocked.example /var/log/wsa/dns.jsonl"

# a second bridge pair (a 4-port bypass card): its own segment (br1), filtered the same way, never joined to the first
#   client2 (10.9.1.5) ── lan2 ─[ br1 ]─ wan2 ── upstream2 (10.9.1.1: DNS server)
if [ "$STAGE" = first ]; then
  ip netns add upstream2
  ip netns add client2
  ip link add wan2 type veth peer name r0 netns upstream2
  ip link add lan2 type veth peer name c0 netns client2
  ip -n upstream2 addr add 10.9.1.1/24 dev r0
  ip -n client2 addr add 10.9.1.5/24 dev c0
  for n in upstream2 client2; do ip -n "$n" link set lo up; done
  ip -n upstream2 link set r0 up
  ip -n client2 link set c0 up
  ip netns exec upstream2 dnsmasq --no-resolv --no-hosts --bind-interfaces --listen-address=10.9.1.1 \
    --address=/allowed.example/10.9.1.80 --address=/blocked.example/10.9.1.81 --pid-file=/run/test-dnsmasq2.pid
  udevadm trigger --subsystem-match=net --action=add && udevadm settle
  WSA_SKIP_LOOPCHECK=1 wsa-bridge add-pair wan2 lan2 >/tmp/pair.out 2>&1
  check "wsa-bridge add-pair" "grep -q 'wsa-bridge confirm' /tmp/pair.out"
  for _ in $(seq 1 20); do [ -d /sys/class/net/br1/brif/lan2 ] && [ -d /sys/class/net/br1/brif/wan2 ] && break; sleep 0.5; done
  check "wan2 and lan2 are in br1 (not in br0)" "[ -d /sys/class/net/br1/brif/lan2 ] && [ -d /sys/class/net/br1/brif/wan2 ] && [ ! -e /sys/class/net/br0/brif/lan2 ]"
  st=$(wsa-bridge status)
  check "second pair waits for confirmation" "[[ \"\$st\" == *'Second pair (bridge br1): WAN wan2, LAN lan2 - WAITING'* ]]"
  wsa-bridge confirm >/dev/null
  check "second pair confirmed, first pair kept" "grep -qx confirmed2=yes /etc/wsa/bridge && grep -qx confirmed=yes /etc/wsa/bridge && grep -qx lan=lan1 /etc/wsa/bridge"
  wsa-bridge swap 2 >/dev/null
  check "wsa-bridge swap 2 swaps only the second pair" "grep -qx lan2=wan2 /etc/wsa/bridge && grep -qx lan=lan1 /etc/wsa/bridge"
  wsa-bridge swap 2 >/dev/null
  dig2() { ip netns exec client2 dig +short +time=2 +tries=2 @10.9.1.1 "$1" A | tail -1; }
  for _ in $(seq 1 30); do [ "$(dig2 blocked.example)" = "$block_ip" ] && break; sleep 1; done
  check "second pair: a client reaches its own DNS server" "[ \"\$(dig2 allowed.example)\" = 10.9.1.80 ]"
  check "second pair: the blocked site is blocked there too" "[ \"\$(dig2 blocked.example)\" = '$block_ip' ]"
  check "first pair still filtered" "[ \"\$(dig_c blocked.example)\" = '$block_ip' ]"
  printf '[relay]\nkind = "silicom"\npci = "0000:03:00.0"\nfamily = "i82576"\nmore_pairs = ["0000:03:00.2"]\n' > /run/g2.toml
  check "remove-pair refused while the bypass card drives the pair" \
    "! WSA_GUARD_CONF=/run/g2.toml wsa-bridge remove-pair >/dev/null 2>&1 && grep -q '^wan2=' /etc/wsa/bridge"
  rm -f /run/g2.toml
  wsa-bridge remove-pair >/dev/null
  check "wsa-bridge remove-pair: br1 gone, first pair untouched" \
    "[ ! -d /sys/class/net/br1 ] && ! grep -q '^wan2=' /etc/wsa/bridge && [ -d /sys/class/net/br0/brif/lan1 ]"
  kill "$(cat /run/test-dnsmasq2.pid)" 2>/dev/null || true
  ip netns del client2; ip netns del upstream2
fi
check "block page answers" "curl -s -o /dev/null -w '%{http_code}' http://$block_ip/ | grep -q 200"
# branding as the web interface saves it (mode 644): the block page (its own user) reads the name and the logo
printf '{"name": "Install Test Org", "block_title": "Not here: {site}"}' > /etc/wsa/branding.json
printf '\x89PNG\r\n\x1a\n0000' > /etc/wsa/branding-logo
chmod 644 /etc/wsa/branding.json /etc/wsa/branding-logo
bpage=$(curl -s -H 'Host: blocked.example' "http://$block_ip/")
check "block page: organisation name, own title and logo" "[[ \"\$bpage\" == *'Install Test Org'* && \"\$bpage\" == *'Not here: blocked.example'* ]] \
  && [ \"\$(curl -s -o /dev/null -w '%{content_type}' -H 'Host: blocked.example' http://$block_ip/__logo)\" = image/png ]"
rm -f /etc/wsa/branding.json /etc/wsa/branding-logo

# an access request from the block page reaches the web interface (block page: its own user and state folder)
if [ "$STAGE" = first ]; then
  page=$(curl -s -H 'Host: blocked.example' "http://$block_ip/")
  form=$(printf '%s' "$page" | grep -o 'name="\(site\|t\|mac\)" value="[^"]*"' | sed 's/name="\([a-z]*\)" value="\([^"]*\)"/\1=\2/' | paste -sd'&')
  sent=$(curl -s -H 'Host: blocked.example' --data "$form&who=Tester&why=Needed+for+a+test" "http://$block_ip/__request")
  check "block page: the request form is offered and the request is sent" "[[ \"\$sent\" == *'Request sent'* ]]"
  got=$(python3 - "$block_ip" "$(cat /root/tester.pw)" <<'EOF2'
import http.cookiejar, json, ssl, sys, urllib.request
ip, pw = sys.argv[1:]
ctx = ssl.create_default_context(cafile="/etc/wsa/web.pem")
op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                 urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
def call(m, p, b=None):
    r = urllib.request.Request(f"https://{ip}:8443" + p, method=m, data=json.dumps(b).encode() if b is not None else None,
                               headers={"X-WSA": "1", "Content-Type": "application/json"})
    with op.open(r, timeout=20) as x:
        return json.load(x)
call("POST", "/api/auth/login", {"username": "tester", "password": pw})
r = call("GET", "/api/requests")
print(" ".join(f"{x['site']}:{x['who']}" for x in r["items"]))
EOF2
)
  check "web interface: the request arrived" "[[ ' $got ' == *' blocked.example:Tester '* ]]"
fi

# proxy mode (Settings, Proxy): off after an install; on, it decides like the bridge
if [ "$STAGE" = first ]; then
  check "proxy mode off after an install" "! ss -ltnH 'sport = :3128' | grep -q ."
  cat > /etc/wsa/proxy.json <<EOF2
{"enabled": true, "port": 3128, "allow": ["$block_ip/32"], "blockpage": "127.0.0.1:80", "pac_file": "/etc/wsa/proxy.pac"}
EOF2
  echo 'function FindProxyForURL(url, host) { return "PROXY %ADDR%:3128; DIRECT"; }' > /etc/wsa/proxy.pac
  chmod 644 /etc/wsa/proxy.json /etc/wsa/proxy.pac
  for _ in $(seq 1 30); do ss -ltnH 'sport = :3128' | grep -q . && break; sleep 0.5; done
  # (from the box's own address: the test client has no route to the management network)
  px() { curl -s --max-time 10 --interface "$block_ip" --noproxy '' "$@"; }
  check "proxy: the setup file, with the box's address" "px http://$block_ip:3128/proxy.pac | grep -q 'PROXY $block_ip:3128'"
  check "proxy: WPAD file from the block page" "px -H 'Host: wpad' http://$block_ip/wpad.dat | grep -q 'PROXY $block_ip:3128'"
  check "proxy: a blocked HTTP site gets the block page, for this device" \
    "px -x http://$block_ip:3128 http://blocked.example/ | grep -q '$block_ip'"
  check "proxy: a blocked HTTPS site is refused" \
    "[ \"\$(px -o /dev/null -w '%{http_connect}' -x http://$block_ip:3128 https://blocked.example/)\" = 403 ]"
  check "proxy: in the connection log" "python3 -I -c 'import json,sys; sys.exit(not any(d.get(\"proto\") == \"proxy\" and d.get(\"sni\") == \"blocked.example\" and d.get(\"action\") == \"block\" for d in map(json.loads, open(\"/var/log/wsa/flows.jsonl\"))))'"
  rm -f /etc/wsa/proxy.json /etc/wsa/proxy.pac
  for _ in $(seq 1 30); do ss -ltnH 'sport = :3128' | grep -q . || break; sleep 0.5; done
  check "proxy off again" "! ss -ltnH 'sport = :3128' | grep -q ."
fi

# fail-open: with the filter stopped, traffic passes unfiltered (never cut off)
systemctl stop wsa-dns
check "filter stopped: traffic still passes, unfiltered (fail-open)" "[ \"\$(dig_c blocked.example)\" = 10.9.0.81 ]"
systemctl start wsa-dns
for _ in $(seq 1 20); do [ "$(dig_c blocked.example)" = "$block_ip" ] && break; sleep 0.5; done
check "filter started again: blocking again" "[ \"\$(dig_c blocked.example)\" = '$block_ip' ]"

echo "$STAGE: $fails failed"
[ "$fails" = 0 ]
