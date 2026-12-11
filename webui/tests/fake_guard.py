#!/usr/bin/env python3
"""Stand-in for wsa-guard in tests. `check` accepts a config like the real one does (relays need a health check);
`set inline` holds until SIGINT, like feeding the relay board. Calls are written to FAKE_GUARD_LOG."""
import os
import signal
import sys
import time
import tomllib

log = os.environ["FAKE_GUARD_LOG"]
a = sys.argv[1:]
cfg = a[1] if a[:1] == ["--config"] else "/etc/wsa/guard.toml"
a = a[2:] if a[:1] == ["--config"] else a


def note(x):
    with open(log, "a") as f:
        f.write(x + "\n")


if a[:2] == ["silicom", "list"]:
    if os.path.exists(log + ".no-card"):
        print("[]")
    elif os.path.exists(log + ".four-port"):   # a 4-port card: two bypass pairs
        print('[{"pci": "0000:03:00.0", "family": "i82576", "model": "PEG4BPI6", "ports": ["enp3s0f0", "enp3s0f1"]}, '
              '{"pci": "0000:03:00.2", "family": "i82576", "model": "PEG4BPI6", "ports": ["enp3s0f2", "enp3s0f3"]}]')
    else:
        print('[{"pci": "0000:03:00.0", "family": "i82576", "model": "PEG2BPI6", "ports": ["enp3s0f0", "enp3s0f1"]}]')
    sys.exit(0)
if a[:2] == ["silicom", "detect"]:
    note("silicom detect " + " ".join(a[2:]))
    print('{"version": 161, "status": 16, "bypass": false, "watchdog": false, "watchdog_ms": 0}')
    sys.exit(0)
try:
    c = tomllib.load(open(cfg, "rb"))
except (OSError, tomllib.TOMLDecodeError) as e:
    print(f"wsa-guard: {cfg}: {e}", file=sys.stderr)
    sys.exit(1)
relay = c.get("relay", {})
if relay.get("kind", "none") != "none" and not c.get("check"):
    print("wsa-guard: at least one [[check]] is needed before relays may put the box inline", file=sys.stderr)
    sys.exit(1)
if a == ["check"]:
    print("config OK")
    sys.exit(0)
if a == ["set", "inline"]:
    note(f"inline feed_mask={relay.get('feed_mask', 0)}")
    stop = []
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    while not stop:
        time.sleep(0.05)
    note("bypass")
    sys.exit(0)
sys.exit(2)
