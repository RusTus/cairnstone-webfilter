#!/bin/bash
# Alerts by email and webhook: the web UI against a stand-in mail server (STARTTLS, sign-in) and webhook receiver
# (HTTPS), both with a certificate the test trusts (verification stays on).
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); port=${PORT:-18640}; smtp=$((port + 1)); hook=$((port + 2))
cleanup() { for p in ${pid:-} ${fpid:-}; do kill "$p" 2>/dev/null || true; done; rm -rf "$tmp"; }
trap cleanup EXIT
python3 webui/tests/test_alerts_unit.py
python3 webui/tests/sample_logs.py "$tmp/logs" 2 >/dev/null
sed -e 's/@BLOCK_IPV4@/192.0.2.1/' -e "s#/var/lib/wsa/lists#$tmp/lists#" dnsfilter/filter.default.toml > "$tmp/filter.toml"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -days 2 -keyout "$tmp/k.pem" -out "$tmp/c.pem" 2>/dev/null
cat "$tmp/k.pem" "$tmp/c.pem" > "$tmp/srv.pem"
python3 webui/tests/fake_alert_servers.py "$smtp" "$hook" "$tmp/srv.pem" "$tmp/got.jsonl" &
fpid=$!
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
WSA_DEV=1 WSA_STATE_DIR="$tmp/state" WSA_FILTER="$tmp/filter.toml" WSA_RELOAD=true WSA_LOG_DIR="$tmp/logs" \
  WSA_LISTS_DIR="$tmp/lists" WSA_HISTORY_EVERY=0 WSA_SYNC_EVERY=0 WSA_SENSE_STATE="$tmp/sense.json" \
  WSA_DNS_BIN="$PWD/webui/tests/fake_wsa_dns.py" WSA_ALERTS_CONF="$tmp/alerts.json" WSA_ALERTS_EVERY=1 WSA_SUMMARY_CONF="$tmp/summary.json" WSA_MANAGER_CONF="$tmp/manager.json" WSA_BRANDING="$tmp/branding.json" WSA_BRANDING_LOGO="$tmp/branding-logo" WSA_SIEM_CONF="$tmp/siem.json" WSA_SIEM_EVERY=0.3 \
  WSA_IDS_EVE="$tmp/ids/eve.json" \
  WSA_ALERTS_CA="$tmp/c.pem" python3 -m uvicorn wsaweb.main:app --app-dir webui --host 127.0.0.1 --port "$port" \
  >"$tmp/log" 2>&1 &
pid=$!
for _ in $(seq 50); do curl -s --noproxy '*' -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.2; done
python3 webui/tests/test_alerts.py "http://127.0.0.1:$port" "$tmp" "$smtp" "$hook" || { tail -n 20 "$tmp/log"; exit 1; }
echo "--- summary report by email"
python3 webui/tests/test_summary.py "http://127.0.0.1:$port" "$tmp" || { tail -n 20 "$tmp/log"; exit 1; }
echo "--- monthly summary for managers"
python3 webui/tests/test_manager.py "http://127.0.0.1:$port" "$tmp" || { tail -n 20 "$tmp/log"; exit 1; }
echo "--- syslog / SIEM"
python3 webui/tests/test_siem.py "http://127.0.0.1:$port" "$tmp" "$tmp/srv.pem" "$tmp/c.pem" || { tail -n 20 "$tmp/log"; exit 1; }
