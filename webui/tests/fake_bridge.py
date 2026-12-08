#!/usr/bin/env python3
"""Stand-in for other wsa-bridge commands in tests (swap [2], add-pair WAN LAN, remove-pair): notes the arguments
in the file named first."""
import sys

with open(sys.argv[1], "a") as f:
    f.write(" ".join(sys.argv[2:]) + "\n")
