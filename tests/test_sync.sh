#!/bin/bash
# Sites sync: three web UIs over HTTPS (each its own certificate, state and filter.toml) join, share policy
# changes, keep their own subnets, and remove a box.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
# each box has a start script (the test stops and starts boxes to take them offline); its PID goes in $d/pid
cleanup() { for p in "$tmp"/*/pid; do kill "$(cat "$p")" 2>/dev/null || true; done; rm -rf "$tmp"; }
trap cleanup EXIT
python3 webui/tests/sample_logs.py "$tmp/logs" 1 >/dev/null
base=${PORT:-18600}
urls=()
for n in a b c; do
  d="$tmp/$n"; mkdir -p "$d/state" "$d/logs"
  sed -e 's/@BLOCK_IPV4@/192.0.2.1/' -e "s#/var/lib/wsa/lists#$d/lists#" dnsfilter/filter.default.toml > "$d/filter.toml"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=box-$n" -addext subjectAltName=IP:127.0.0.1 -days 2 \
    -keyout "$d/key.pem" -out "$d/cert.pem" 2>/dev/null
  cat "$d/key.pem" "$d/cert.pem" > "$d/web.pem"
  port=$((base + ${#urls[@]}))
  cat > "$d/start.sh" <<EOS
#!/bin/bash
cd "$PWD"
WSA_DEV=1 WSA_STATE_DIR="$d/state" WSA_FILTER="$d/filter.toml" WSA_RELOAD=true WSA_LOG_DIR="$d/logs" \\
  WSA_WEB_CERT="$d/web.pem" WSA_LISTS_DIR="$d/lists" WSA_LISTS_CONF="$d/lists.conf" WSA_HISTORY_EVERY=0 \\
  WSA_SENSE_STATE="$d/sense.json" WSA_SYNC_EVERY=1 WSA_BOX_NAME="site-$n" \\
  WSA_DNS_BIN="${WSA_DNS_BIN:-$PWD/webui/tests/fake_wsa_dns.py}" \\
  python3 -m uvicorn wsaweb.main:app --app-dir webui --host 127.0.0.1 --port "$port" \\
  --ssl-certfile "$d/web.pem" >>"$d/log" 2>&1 &
echo \$! > "$d/pid"
EOS
  bash "$d/start.sh"
  urls+=("https://127.0.0.1:$port")
done
for u in "${urls[@]}"; do
  for _ in $(seq 50); do curl -sk --noproxy '*' -o /dev/null "$u/" && break; sleep 0.2; done
done
python3 webui/tests/test_sync.py "$tmp" "${urls[@]}" || { tail -n 20 "$tmp"/*/log; exit 1; }
