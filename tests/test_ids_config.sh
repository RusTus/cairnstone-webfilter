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
# the connection records go to a file in a memory-only area (/run/wsaflows); here a file in $tmp
flows="outputs.1.eve-log.filename=$tmp/flow.json"
grep -q 'filename: /run/wsaflows/flow.json' systemd/etc/ids.yaml || { echo "FAIL the flow file moved: fix outputs.1 above"; exit 1; }
suricata -c systemd/etc/ids.yaml -r "$tmp/t.pcap" -S "$tmp/test.rules" -l "$tmp" -k none --set "$flows" \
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
# eve.json still holds only the alerts; the connection records reach the file and tell the two apart.
mkdir -p "$tmp/r2"
echo 'alert ip 203.0.113.0/24 any -> $HOME_NET any (msg:"ET CINS Active Threat Intelligence Poor Reputation IP group 1"; classtype:misc-attack; sid:2403300; rev:1;)' > "$tmp/rep.rules"
python3 webui/tests/make_flow_pcap.py "$tmp/f.pcap" 203.0.113.7:1 203.0.113.8:4
suricata -c systemd/etc/ids.yaml -r "$tmp/f.pcap" -S "$tmp/rep.rules" -l "$tmp/r2" -k none --set "outputs.1.eve-log.filename=$tmp/r2/flow.json" \
  --set 'vars.address-groups.HOME_NET=[192.0.2.0/24]' >"$tmp/r2.out" 2>&1 || { cat "$tmp/r2.out"; exit 1; }
if grep -E '^(W|E):' "$tmp/r2.out"; then echo "FAIL warnings or errors"; exit 1; fi
WSA_IDS_FLOW_FILE="$tmp/r2/flow.json" python3 - "$tmp/r2/eve.json" <<'PY'
import json, sys
sys.path.insert(0, "webui")
from wsaweb import ids
ev = [json.loads(x) for x in open(sys.argv[1])]
assert [e["event_type"] for e in ev] == ["alert", "alert"], ev
assert ids.READER.step(1700000100) >= 2   # the web UI's reader: whole lines, flows only
a = ids._parse(open(sys.argv[1], "rb").read().splitlines()[0])
assert ids.reputation(a["sig"]) and a["sev"] == 2, a
assert ids.FLOWS.connected("203.0.113.7", "192.0.2.111", 1700000000) is None, "one answer to a scanner is not a connection"
assert ids.FLOWS.connected("203.0.113.8", "192.0.2.111", 1700000001), "4 answers: it got further"
st = [json.loads(x) for x in open(sys.argv[1].replace("eve.json", "stats.json"))][-1]["stats"]["flow"]["end"]["state"]
ended = sum(v for k, v in st.items() if k.endswith("_delta"))
assert ended == len(open(ids.FLOW_FILE).readlines()) == 2, (ended, st)   # the missed count compares these two
print("ok   connection records reach the file; a scanner answered once is told apart from one that got further")
PY
# a full memory-only area never holds Suricata up: records are dropped, every alert is still written (needs root to
# mount a small tmpfs; skipped where that is not allowed)
mkdir -p "$tmp/full" "$tmp/r3"
if mount -t tmpfs -o size=64k tmpfs "$tmp/full" 2>/dev/null; then
  trap 'umount "$tmp/full" 2>/dev/null; rm -rf "$tmp"' EXIT
  head -c 60000 /dev/zero > "$tmp/full/pad"
  args=(); for i in $(seq 2 199); do args+=("203.0.113.$i:3"); done
  python3 webui/tests/make_flow_pcap.py "$tmp/big.pcap" "${args[@]}"
  start=$(date +%s)
  suricata -c systemd/etc/ids.yaml -r "$tmp/big.pcap" -S "$tmp/rep.rules" -l "$tmp/r3" -k none \
    --set "outputs.1.eve-log.filename=$tmp/full/flow.json" --set 'vars.address-groups.HOME_NET=[192.0.2.0/24]' \
    >"$tmp/r3.out" 2>&1 || { cat "$tmp/r3.out"; exit 1; }
  took=$(( $(date +%s) - start ))
  n=$(grep -c '"event_type":"alert"' "$tmp/r3/eve.json")
  [ "$n" = 198 ] || { echo "FAIL $n of 198 alerts written with the area full"; exit 1; }
  [ "$took" -lt 15 ] || { echo "FAIL Suricata took ${took}s with the area full"; exit 1; }
  echo "ok   a full connection-record area drops records without holding up detection ($n alerts, ${took}s)"
else
  echo "skip full connection-record area (cannot mount a tmpfs here)"
fi
