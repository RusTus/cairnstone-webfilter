#!/bin/bash
# The intrusion detection settings (systemd/etc/ids.yaml) with the real Suricata: the configuration loads, a test
# rule fires on a generated packet, and eve.json holds only alerts in the shape the web UI reads.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v suricata >/dev/null || { echo "suricata is not installed"; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
export WSA_STATE_DIR="$tmp/state"
echo 'alert dns any any -> any any (msg:"WSA test lookup"; dns.query; content:"testmyids"; nocase; classtype:trojan-activity; sid:9000001; rev:1;)' > "$tmp/test.rules"
suricata -c systemd/etc/ids.yaml -T -S "$tmp/test.rules" -l "$tmp" >"$tmp/t.out" 2>&1 || { cat "$tmp/t.out"; exit 1; }
python3 webui/tests/make_pcap.py "$tmp/t.pcap" testmyids.example.com 10.1.2.3
# the connection records go to the web UI's socket: a listener here stands in for it
python3 -I - "$tmp/flow.sock" "$tmp/flows.jsonl" <<'PY' & lp=$!
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.bind(sys.argv[1]); s.settimeout(20)
with open(sys.argv[2], "wb") as f:
    try:
        while True:
            f.write(s.recv(65536) + b"\n"); f.flush()
    except socket.timeout:
        pass
PY
for _ in $(seq 50); do [ -S "$tmp/flow.sock" ] && break; sleep 0.1; done
sock="outputs.1.eve-log.filename=$tmp/flow.sock"
grep -q 'filename: /run/wsa-web/ids-flow.sock' systemd/etc/ids.yaml || { echo "FAIL the flow socket moved: fix outputs.1 above"; exit 1; }
suricata -c systemd/etc/ids.yaml -r "$tmp/t.pcap" -S "$tmp/test.rules" -l "$tmp" -k none --set "$sock" \
  --set 'vars.address-groups.HOME_NET=[10.0.0.0/8]' >"$tmp/r.out" 2>&1 || { cat "$tmp/r.out"; exit 1; }
if grep -E '^(W|E):' "$tmp/r.out"; then echo "FAIL warnings or errors"; exit 1; fi
python3 - "$tmp/eve.json" <<'PY'
import json, sys
ev = [json.loads(x) for x in open(sys.argv[1])]
assert [e["event_type"] for e in ev] == ["alert"], ev
a = ev[0]
assert a["alert"]["signature_id"] == 9000001 and a["alert"]["severity"] == 1 and a["src_ip"] == "10.1.2.3", a
sys.path.insert(0, "webui")
from wsaweb.ids import _parse
p = _parse(open(sys.argv[1], "rb").read().splitlines()[0])
assert p["sid"] == 9000001 and p["src"] == "10.1.2.3" and p["t"] == 1700000000, p
print("ok   Suricata loads the settings, the test rule fires, the web UI reads the alert")
PY
# IP-reputation hits on an exposed VPN endpoint: a scanner answered once, an address that got further (4 answers).
# eve.json still holds only the alerts; the connection records reach the socket and tell the two apart.
mkdir -p "$tmp/r2"
echo 'alert ip 203.0.113.0/24 any -> $HOME_NET any (msg:"ET CINS Active Threat Intelligence Poor Reputation IP group 1"; classtype:misc-attack; sid:2403300; rev:1;)' > "$tmp/rep.rules"
python3 webui/tests/make_flow_pcap.py "$tmp/f.pcap" 203.0.113.7:1 203.0.113.8:4
suricata -c systemd/etc/ids.yaml -r "$tmp/f.pcap" -S "$tmp/rep.rules" -l "$tmp/r2" -k none --set "$sock" \
  --set 'vars.address-groups.HOME_NET=[192.0.2.0/24]' >"$tmp/r2.out" 2>&1 || { cat "$tmp/r2.out"; exit 1; }
if grep -E '^(W|E):' "$tmp/r2.out"; then echo "FAIL warnings or errors"; exit 1; fi
sleep 1; kill $lp 2>/dev/null || true; wait $lp 2>/dev/null || true
python3 - "$tmp/r2/eve.json" "$tmp/flows.jsonl" <<'PY'
import json, sys
sys.path.insert(0, "webui")
from wsaweb import ids
ev = [json.loads(x) for x in open(sys.argv[1])]
assert [e["event_type"] for e in ev] == ["alert", "alert"], ev
for raw in open(sys.argv[2], "rb").read().splitlines():
    ids.FLOWS.take(raw)
a = ids._parse(open(sys.argv[1], "rb").read().splitlines()[0])
assert ids.reputation(a["sig"]) and a["sev"] == 2, a
assert ids.FLOWS.connected("203.0.113.7", "192.0.2.111", 1700000000) is None, "one answer to a scanner is not a connection"
assert ids.FLOWS.connected("203.0.113.8", "192.0.2.111", 1700000001), "4 answers: it got further"
print("ok   connection records reach the socket; a scanner answered once is told apart from one that got further")
PY
