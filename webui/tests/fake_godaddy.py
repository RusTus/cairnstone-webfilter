#!/usr/bin/env python3
"""Stand-in for wsa-acme-godaddy in tests: `check NAME` fails like a refused account for names starting "denied."."""
import sys

if sys.argv[1:2] == ["check"] and sys.argv[2].startswith("denied."):
    print("GoDaddy: GoDaddy refused this account access to its DNS API (ACCESS_DENIED).", file=sys.stderr)
    sys.exit(1)
sys.exit(0)
