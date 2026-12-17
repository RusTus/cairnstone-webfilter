#!/bin/bash
# Web UI smoke test: starts the API in dev mode (admin/admin) on sample logs and checks the main routes.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); port=${PORT:-18443}
cleanup() { [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null; [ -n "${sockpid:-}" ] && kill "$sockpid" 2>/dev/null; [ -n "${ghpid:-}" ] && kill "$ghpid" 2>/dev/null; [ -n "${lspid:-}" ] && kill "$lspid" 2>/dev/null; rm -rf "$tmp"; }
trap cleanup EXIT
python3 webui/tests/sample_logs.py "$tmp/logs" 2 >/dev/null
mkdir -p "$tmp/lists"
for c in malware phishing cryptojacking gambling games dating social_networks warez filehosting vpn doh; do
  printf '%s-1.example\n%s-2.example\n' "$c" "$c" > "$tmp/lists/$c.txt"
done
sed -e 's/@BLOCK_IPV4@/192.0.2.1/' -e "s#/var/lib/wsa/lists#$tmp/lists#" dnsfilter/filter.default.toml > "$tmp/filter.toml"
cp systemd/etc/lists.conf "$tmp/lists.conf"
printf 'wan=wan0\nlan=lan0\n' > "$tmp/bridge"
printf '%s\n' 'alert tcp any any -> any any (msg:"one"; sid:1;)' '# alert tcp any any -> any any (msg:"off"; sid:2;)' \
  'alert dns any any -> any any (msg:"two"; sid:3;)' > "$tmp/rules.src"
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=test -days 2 -keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
cat "$tmp/key.pem" "$tmp/cert.pem" > "$tmp/web.pem"; cp "$tmp/web.pem" "$tmp/builtin.pem"
export WSA_LOG_DIR="$tmp/logs" WSA_SENSE_STATE="$tmp/sense.json" WSA_LISTS_CONF="$tmp/lists.conf" \
  WSA_LISTS_START="touch $tmp/lists-started" WSA_LISTS_RUNNING=false \
  WSA_IDENTIFY_CONF="$tmp/identify.conf" WSA_IDENTIFY_AGAIN="$tmp/identify-again" \
  WSA_WEB_CERT="$tmp/web.pem" WSA_HISTORY_EVERY=0 WSA_BUILTIN_CERT="$tmp/builtin.pem" \
  WSA_ACME_DIR="$tmp/acme" WSA_LE_DIR="$tmp/le" WSA_CERTBOT="$PWD/webui/tests/fake_certbot.py" \
  WSA_CERT_DEPLOY="$PWD/tools/wsa-cert-deploy" WSA_ACME_GODADDY="$PWD/webui/tests/fake_godaddy.py" WSA_WEB_RESTART="touch $tmp/restarted" \
  WSA_INBOUND="$tmp/inbound.json" WSA_IDS_CONF="$tmp/ids.conf" WSA_IDS_EVE="$tmp/ids/eve.json" WSA_IDS_FLOW_FILE="$tmp/ids-flow.json" WSA_IDS_RULES="$tmp/suricata.rules" \
  WSA_SYSTEMCTL="$PWD/webui/tests/fake_systemctl.py" FAKE_SYSTEMCTL_STATE="$tmp/systemctl.json" \
  FAKE_RULES_SRC="$tmp/rules.src" WSA_BRIDGE_CONF="$tmp/bridge" WSA_ASSISTANT_CONF="$tmp/assistant.json" \
  WSA_BACKUP_BIN="python3 -I $PWD/tools/wsa-backup" WSA_ROOT="$tmp/root" WSA_ROLLBACK_RUN="" \
  WSA_REQUESTS_DIR="$tmp/requests" WSA_REQUESTS_CONF="$tmp/requests.json" WSA_MEMINFO="$tmp/meminfo" \
  WSA_REPORT_BIN="python3 $PWD/webui/tests/fake_report.py" FAKE_REPORT_DIR="$tmp/hw" \
  WSA_BRANDING="$tmp/branding.json" WSA_BRANDING_LOGO="$tmp/branding-logo" WSA_WEB_CONF="$tmp/web.json" \
  WSA_DIRECTORY_CONF="$tmp/directory.json" WSA_LANGUAGE="$tmp/language.json" WSA_PROXY_CONF="$tmp/proxy.json" WSA_PROXY_PAC="$tmp/proxy.pac" WSA_BLOCKPAGE_ENV="$tmp/blockpage.env" WSA_INSPECT_CONF="$tmp/inspect.json" WSA_SEARCHES_CONF="$tmp/searches.json" WSA_APPS_LOCAL="$tmp/apps-local.json" WSA_DOWNLOADS_LOCAL="$tmp/downloads.json" WSA_SCAN_CONF="$tmp/scan.json" WSA_CLAMD_SOCKET="$tmp/clamd.sock" WSA_CLAMAV_DB="$tmp/clamav" WSA_FRESHCLAM_LOG="$tmp/freshclam.log" WSA_DETECT_CONF="$tmp/detect.json" WSA_INSPECT_CA="$tmp/inspect-ca.pem" WSA_INSPECT_KEY="$tmp/inspect-ca.key" WSA_BANKING_LIST="$tmp/lists/banking.txt" WSA_LDAP_MOCK="$PWD/webui/tests/ldap_mock.json" \
  WSA_SYSFS="$tmp/sysnet" WSA_GUARD_CONF="$tmp/guard.toml" WSA_GUARD_BIN="python3 $PWD/webui/tests/fake_guard.py" \
  FAKE_GUARD_LOG="$tmp/guard.log" WSA_MODPROBE=true WSA_MODULES_LOAD="$tmp/modules-bypass.conf" \
  WSA_BYPASS_TEST_SECS=2 WSA_BYPASS_RELEASE_SECS=1 WSA_IOPORTS="$tmp/ioports" WSA_PCI_DIR="$tmp/pci" \
  WSA_HWMON="$tmp/hwmon" WSA_SYS_BLOCK="$tmp/block" WSA_SMARTCTL="python3 $PWD/webui/tests/fake_smartctl.py" \
  FAKE_SMART_DIR="$tmp/smart" WSA_MGMT=enp3s0 WSA_GUARD_STATE="$tmp/guard.state" WSA_BRIDGE_SWAP="python3 $PWD/webui/tests/fake_bridge.py $tmp/swapped swap" WSA_BRIDGE_PAIR="python3 $PWD/webui/tests/fake_bridge.py $tmp/paired" WSA_BRIDGE_CONFIRM="touch $tmp/confirmed" WSA_BRIDGE_APPLY="python3 $PWD/webui/tests/fake_bridge_apply.py $tmp/applied" WSA_PORTS_SUGGESTED="$tmp/ports.suggested" WSA_PROC_ROUTE="$tmp/route"
mkdir -p "$tmp/sysnet"; cp guard/guard.vm.toml "$tmp/guard.toml"
# a fake root for the Settings page's helper (wsa-system): Debian's network and time files
mkdir -p "$tmp/root/etc/network" "$tmp/root/usr/share/zoneinfo/Europe" "$tmp/root/usr/lib/systemd/system"
printf 'auto lo\niface lo inet loopback\n\nallow-hotplug ens33\niface ens33 inet dhcp\n' > "$tmp/root/etc/network/interfaces"
printf 'nameserver 192.168.137.2\n' > "$tmp/root/etc/resolv.conf"
printf '127.0.0.1\tlocalhost\n127.0.1.1\tfilter-1\n' > "$tmp/root/etc/hosts"; echo filter-1 > "$tmp/root/etc/hostname"
touch "$tmp/root/usr/share/zoneinfo/Europe/London" "$tmp/root/usr/lib/systemd/system/systemd-timesyncd.service"
export WSA_SYSTEM_FAKE="$tmp/syscmds" WSA_SYSTEM_RUN="python3 -I" WSA_SYSTEM_LATER="python3 -I" \
  WSA_TIMEDATECTL="python3 $PWD/webui/tests/fake_timedatectl.py" \
  WSA_SYSTEM_IP='{"-4 route show default": [{"gateway": "192.168.137.2", "dev": "ens33"}], "-4 addr show dev ens33": [{"addr_info": [{"family": "inet", "local": "192.168.137.133", "prefixlen": 24}]}]}'
python3 webui/tests/fake_dns_socket.py "$tmp/dns.sock" "$tmp/filter.toml" & sockpid=$!
# Settings, Updates: a stand-in GitHub, and an "installer" that only records the version it was asked for
ghport=$((port + 1)); echo '{}' > "$tmp/gh.json"
FAKE_GH_STATE="$tmp/gh.json" python3 webui/tests/fake_github.py "$ghport" & ghpid=$!
# Settings, Lansweeper: a stand-in for the Lansweeper Data API
lsport=$((port + 2)); python3 webui/tests/fake_lansweeper.py "$lsport" & lspid=$!
export WSA_LANSWEEPER_API="http://127.0.0.1:$lsport/api/v2/graphql" WSA_LANSWEEPER_CONF="$tmp/lansweeper.json"
printf '#!/bin/sh\necho "==> Installing"\nprintf "branch=%%s\\ninstalled=2026-12-05T20:00:00Z\\ncommit=%%s\\n" "$WSA_BRANCH" "$WSA_COMMIT" > "%s/root/etc/wsa/build"\necho Installed.\n' "$tmp" > "$tmp/fake-update"
chmod +x "$tmp/fake-update"
export WSA_GITHUB_API="http://127.0.0.1:$ghport" WSA_GITHUB="http://127.0.0.1:$ghport" WSA_UPDATE_EVERY=0 WSA_UPDATE_NIGHT=0-24 \
  WSA_UPDATE_RUN="python3 $PWD/webui/tests/fake_systemd_run.py" WSA_UPDATER="$tmp/fake-update"
export WSA_DNS_SOCKET="$tmp/dns.sock" WSA_TERMINAL_CMD=sh WSA_TERMINAL_IDLE=6 WSA_TEMPALLOW_EVERY=1 WSA_STAFF_EVERY=1
WSA_DEV=1 WSA_VPN_BIND=127.0.0.1 WSA_STATE_DIR="$tmp/state" WSA_LISTS_DIR="$tmp/lists" WSA_FILTER="$tmp/filter.toml" WSA_RELOAD=true \
  WSA_DNS_BIN="${WSA_DNS_BIN:-$PWD/webui/tests/fake_wsa_dns.py}" python3 -m uvicorn wsaweb.main:app --app-dir webui --host 127.0.0.1 --port "$port" >"$tmp/log" 2>&1 &
pid=$!
u="http://127.0.0.1:$port"
for _ in $(seq 50); do curl -s --noproxy '*' -o /dev/null "$u/" && break; sleep 0.2; done
fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 (got $2, want $3)"; fail=1; fi; }
c() { curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -b "$tmp/jar" -c "$tmp/jar" "$@"; }
check "page loads" "$(c "$u/")" 200
check "the page's scripts are asked for again after an update" \
  "$(curl -s --noproxy '*' -o /dev/null -D - "$u/static/app.js" | tr -d '\r' | grep -i '^cache-control:' | cut -d' ' -f2)" no-cache
check "api needs sign-in" "$(c "$u/api/activity/summary")" 401
check "login without X-WSA header refused" \
  "$(c -H 'Content-Type: application/json' -d '{"username":"admin","password":"admin"}' "$u/api/auth/login")" 403
check "wrong password refused" "$(c -H 'X-WSA: 1' -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"nope"}' "$u/api/auth/login")" 401
check "login" "$(c -H 'X-WSA: 1' -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"admin"}' "$u/api/auth/login")" 200
check "me" "$(c "$u/api/auth/me")" 200
check "summary" "$(c "$u/api/activity/summary?hours=24")" 200
check "events" "$(c "$u/api/activity/events?site=google")" 200
check "status" "$(c "$u/api/status")" 200
inst=$(curl -s --noproxy '*' -b "$tmp/jar" "$u/api/assistant" | python3 -c 'import json,sys; print(json.load(sys.stdin)["installed"])')
check "assistant: says when its library is missing" "$inst" "$(python3 -c 'import importlib.util as u; print(u.find_spec("anthropic") is not None)')"
check "assistant: cannot be turned on without it" "$(c -X PUT -H 'X-WSA: 1' -H 'Content-Type: application/json' \
  -d '{"enabled":true,"key":"sk-test-good-key-0123456789","model":"m"}' "$u/api/assistant")" \
  "$(python3 -c 'import importlib.util as u; print(200 if u.find_spec("anthropic") else 409)')"
n=$(curl -s --noproxy '*' -b "$tmp/jar" "$u/api/activity/summary?hours=24" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["lookups"] > 0)')
check "summary counts sample lookups" "$n" True
hdr=$(curl -s --noproxy '*' -D - -o /dev/null "$u/")
case "$hdr" in *"content-security-policy"*) check "security headers" yes yes ;; *) check "security headers" no yes ;; esac
echo "--- policy"
python3 webui/tests/test_policy.py "$u" "$tmp/filter.toml" || fail=1
echo "--- device detector"
python3 sense/test_wsasense.py || fail=1
echo "--- device identification"
python3 sense/test_wsaidentify.py || fail=1
echo "--- devices"
python3 webui/tests/test_devices.py "$u" || fail=1
echo "--- IoT devices"
python3 webui/tests/test_iot.py "$u" "$tmp" || fail=1
echo "--- new devices wait"
python3 webui/tests/test_quarantine.py "$u" "$tmp" || fail=1
echo "--- category lists"
python3 webui/tests/test_lists.py "$u" "$tmp" || fail=1
echo "--- wall screen"
python3 webui/tests/test_wall.py "$u" || fail=1
echo "--- search terms"
python3 webui/tests/test_searches.py "$u" "$tmp/logs" || fail=1
echo "--- policy groups by who"
python3 webui/tests/test_assign.py || fail=1
python3 webui/tests/test_alert_titles.py || fail=1
python3 webui/tests/test_flow_reader.py || fail=1
python3 webui/tests/test_wall_restart.py || fail=1
python3 webui/tests/test_unnamed.py || fail=1
echo "--- users"
python3 webui/tests/test_users.py "$u" "$tmp/state/assign.json" "$tmp/logs" || fail=1
echo "--- sites"
python3 webui/tests/test_sites.py "$u" "$tmp/filter.toml" "$tmp/logs" || fail=1
echo "--- certificate"
python3 webui/tests/test_certs.py "$u" "$tmp" || fail=1
echo "--- intrusion detection"
python3 webui/tests/test_ids.py "$u" "$tmp" || fail=1
python3 webui/tests/test_scanners.py || fail=1
python3 webui/tests/test_certreject.py || fail=1
python3 webui/tests/test_inbound.py "$u" "$tmp/inbound.json" || fail=1
echo "--- diagnostic report"
python3 webui/tests/test_report_api.py "$u" || fail=1
echo "--- settings (time, network)"
python3 webui/tests/test_settings_api.py "$u" "$tmp/root" "$tmp/syscmds" || fail=1
python3 webui/tests/test_webconf.py || fail=1
python3 webui/tests/test_idle.py || fail=1
echo "--- directory"
python3 webui/tests/test_directory.py "$u" "$tmp" || fail=1
echo "--- language"
python3 webui/tests/test_language.py "$u" "$tmp" || fail=1
echo "--- proxy"
python3 webui/tests/test_proxy.py "$u" "$tmp" || fail=1
echo "--- HTTPS inspection"
python3 webui/tests/test_inspection.py "$u" "$tmp" || fail=1
echo "--- why (explain)"
python3 webui/tests/test_explain.py "$u" || fail=1
echo "--- what it needed"
python3 webui/tests/test_needs.py "$u" "$tmp/logs" || fail=1
echo "--- branding"
python3 webui/tests/test_branding.py "$u" || fail=1
echo "--- history"
python3 webui/tests/test_history.py "$u" || fail=1
echo "--- threat detection"
python3 webui/tests/test_detect.py "$u" || fail=1
echo "--- apps"
python3 webui/tests/test_apps.py "$u" "$tmp/apps-local.json" || fail=1
echo "--- downloads"
python3 webui/tests/test_downloads.py "$u" "$tmp/downloads.json" "$tmp/logs" || fail=1
echo "--- virus scanning"
python3 webui/tests/test_scan.py "$u" "$tmp" || fail=1
echo "--- hardware bypass"
python3 webui/tests/test_bypass.py "$u" "$tmp" || fail=1
echo "--- ports and hardware health"
python3 webui/tests/test_health.py "$u" "$tmp" || fail=1
echo "--- backup"
python3 webui/tests/test_backup_api.py "$u" "$tmp/root" "$tmp/logs" || fail=1
echo "--- updates"
python3 webui/tests/test_update.py "$u" "$tmp/root" "$tmp/gh.json" "$tmp/logs" || fail=1
echo "--- access requests"
python3 webui/tests/test_requests.py "$u" "$tmp" "$tmp/filter.toml" || fail=1
echo "--- allow for a while"
python3 webui/tests/test_tempallow.py "$u" "$tmp" || fail=1
echo "--- review the allow list"
python3 webui/tests/test_allowreview.py "$u" "$tmp" || fail=1
echo "--- undo a policy change"
python3 webui/tests/test_undo.py "$u" || fail=1
echo "--- my status (block page)"
python3 webui/tests/test_staffstatus.py "$u" "$tmp" || fail=1
echo "--- Lansweeper"
python3 webui/tests/test_lansweeper.py "$u" "$tmp" || fail=1
echo "--- help desk, two-step sign-in, admin log"
python3 webui/tests/test_hardening.py "$u" || fail=1
echo "--- getting started"
python3 webui/tests/test_setup.py "$u" || fail=1
echo "--- ready to go live"
python3 webui/tests/test_golive.py "$u" "$tmp" || fail=1
echo "--- time and data limits"
python3 webui/tests/test_limits.py "$u" "$tmp" || fail=1
python3 webui/tests/test_dnsvia.py "$u" "$tmp/logs" || fail=1
echo "--- web terminal"
python3 webui/tests/test_terminal.py "$u" "$tmp/logs" || fail=1
echo "--- browser extension"
python3 webui/tests/test_extension.py "$u" "$tmp" || fail=1
echo "--- extension away from the office (the away listener)"
python3 webui/tests/test_away.py || fail=1
python3 webui/tests/test_awayblock.py || fail=1
python3 webui/tests/test_phone.py || fail=1
python3 webui/tests/test_signin.py || fail=1
python3 webui/tests/test_person.py || fail=1
python3 webui/tests/test_worktime.py || fail=1
python3 webui/tests/test_agentdash.py || fail=1
python3 webui/tests/test_elkdns.py || fail=1
python3 webui/tests/test_agent.py || fail=1
python3 webui/tests/test_agentident.py || fail=1
python3 webui/tests/test_agentsign.py || fail=1
python3 webui/tests/test_agentmac.py || fail=1
python3 webui/tests/test_shots.py || fail=1
python3 webui/tests/test_timeline.py || fail=1
python3 webui/tests/test_onscreen.py || fail=1
python3 webui/tests/test_via.py || fail=1
python3 webui/tests/test_vpnusers.py "$u" || fail=1
python3 webui/tests/test_clues.py || fail=1
# each help entry once (a second one with the same name hides the first)
dup=$(grep -oE "^  [a-z_0-9]+: \{" webui/static/help.js | sort | uniq -d)
if [ -n "$dup" ]; then echo "FAIL: help.js has the same entry twice: $dup"; fail=1; fi
if command -v node >/dev/null; then node webui/tests/test_rules.js || fail=1; node webui/tests/test_groupcopy.js || fail=1; fi
echo "--- category corrections"
python3 webui/tests/test_corrections.py "$u" "$tmp/filter.toml" "$tmp/logs" "$tmp/lists" || fail=1
echo "--- sign out"
check "logout" "$(c -X POST -H 'X-WSA: 1' "$u/api/auth/logout")" 200
check "signed out" "$(c "$u/api/auth/me")" 401
[ $fail = 0 ] || { echo "--- server log"; cat "$tmp/log"; exit 1; }
echo "all web UI checks passed"
