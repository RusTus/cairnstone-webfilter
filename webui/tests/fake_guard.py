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
