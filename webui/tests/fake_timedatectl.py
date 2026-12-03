#!/usr/bin/env python3
"""Stand-in for timedatectl in tests: `show` and `show-timesync` with fixed answers."""
import sys

if sys.argv[1:2] == ["show"]:
    print("Timezone=Europe/London\nNTP=yes\nNTPSynchronized=yes\nTimeUSec=Thu 2026-12-03 14:05:00 GMT")
elif sys.argv[1:2] == ["show-timesync"]:
    print("ServerName=0.debian.pool.ntp.org\nServerAddress=192.0.2.123")
