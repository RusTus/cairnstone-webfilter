#!/bin/bash
# Assistant: the web UI with the real client library (in a virtual environment, as on the box) against a stand-in
# for the model API over HTTPS (webui/tests/fake_model_api.py). Nothing is sent to the real API.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); port=${PORT:-18470}; api=$((port + 1))
cleanup() { for p in ${pid:-} ${fpid:-}; do kill "$p" 2>/dev/null || true; done; rm -rf "$tmp"; }
trap cleanup EXIT
python3 -m venv --system-site-packages "$tmp/venv"
"$tmp/venv/bin/pip" install -q --disable-pip-version-check -r webui/requirements-assistant.txt
python3 webui/tests/sample_logs.py "$tmp/logs" 2 >/dev/null
sed -e 's/@BLOCK_IPV4@/192.0.2.1/' -e "s#/var/lib/wsa/lists#$tmp/lists#" dnsfilter/filter.default.toml > "$tmp/filter.toml"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=api -addext subjectAltName=IP:127.0.0.1 \
  -days 2 -keyout "$tmp/api-key.pem" -out "$tmp/api-cert.pem" 2>/dev/null
cat "$tmp/api-key.pem" "$tmp/api-cert.pem" > "$tmp/api.pem"
# a signed-in user (made-up account) at one of the sample devices
mkdir -p "$tmp/state"
python3 -c "import json,sys,time; json.dump({'bindings': {'192.0.2.10': {'user': 'jsmith', 'domain': 'EXAMPLE', \
't': int(time.time()), 'how': 'logon', 'dc': 'dc1'}}}, open(sys.argv[1], 'w'))" "$tmp/state/users.json"
python3 webui/tests/fake_model_api.py "$api" "$tmp/api.pem" "$tmp/api.log" &
fpid=$!
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
WSA_DEV=1 WSA_STATE_DIR="$tmp/state" WSA_FILTER="$tmp/filter.toml" WSA_RELOAD=true WSA_LOG_DIR="$tmp/logs" \
  WSA_LISTS_DIR="$tmp/lists" WSA_LISTS_CONF="$tmp/lists.conf" WSA_HISTORY_EVERY=0 WSA_SYNC_EVERY=0 \
  WSA_SENSE_STATE="$tmp/sense.json" WSA_DNS_BIN="${WSA_DNS_BIN:-$PWD/webui/tests/fake_wsa_dns.py}" \
  WSA_ASSISTANT_CONF="$tmp/assistant.json" WSA_ASSISTANT_URL="https://127.0.0.1:$api" WSA_ASSISTANT_CA="$tmp/api-cert.pem" \
  "$tmp/venv/bin/python3" -I -m uvicorn wsaweb.main:app --app-dir webui --host 127.0.0.1 --port "$port" >"$tmp/log" 2>&1 &
pid=$!
for _ in $(seq 50); do curl -s --noproxy '*' -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.2; done
python3 webui/tests/test_assistant.py "http://127.0.0.1:$port" "$tmp" || { tail -n 30 "$tmp/log"; exit 1; }
