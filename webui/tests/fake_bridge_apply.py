#!/usr/bin/env python3
"""Stand-in for `wsa-bridge apply WAN LAN` in tests: notes the ports; WAN "loop0" fails like the loop check."""
import sys

out, wan, lan = sys.argv[1:4]
if wan == "loop0":
    print(f"Error: {wan} and {lan} are connected to the same network. Bridging them would make a loop and flood it.\n"
          "       Connect WAN and LAN to different networks.", file=sys.stderr)
    sys.exit(1)
with open(out, "w") as f:
    f.write(f"{wan} {lan}\n")
