#!/bin/bash
# The intrusion detection settings (systemd/etc/ids.yaml) with the real Suricata: the configuration loads, a test
# rule fires on a generated packet, and eve.json holds only alerts in the shape the web UI reads.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v suricata >/dev/null || { echo "suricata is not installed"; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
echo 'alert dns any any -> any any (msg:"WSA test lookup"; dns.query; content:"testmyids"; nocase; classtype:trojan-activity; sid:9000001; rev:1;)' > "$tmp/test.rules"
suricata -c systemd/etc/ids.yaml -T -S "$tmp/test.rules" -l "$tmp" >"$tmp/t.out" 2>&1 || { cat "$tmp/t.out"; exit 1; }
python3 webui/tests/make_pcap.py "$tmp/t.pcap" testmyids.example.com 10.1.2.3
suricata -c systemd/etc/ids.yaml -r "$tmp/t.pcap" -S "$tmp/test.rules" -l "$tmp" -k none \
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
