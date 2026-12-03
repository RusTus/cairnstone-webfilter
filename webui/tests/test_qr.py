#!/usr/bin/env python3
"""The web interface's QR encoder (static/qr.js): every code it draws must read back with an independent decoder
(zxing-cpp, test-only). Needs node, zxing-cpp and pillow."""
import json
import os
import subprocess
import sys

import zxingcpp
from PIL import Image

here = os.path.dirname(os.path.abspath(__file__))
out = subprocess.run(["node", os.path.join(here, "qr_encode.js"), os.path.join(here, "..", "static", "qr.js")],
                     capture_output=True, text=True, check=True).stdout
fails = 0
cases = json.loads(out)
for c in cases:
    m = c["m"]
    n, s = len(m), 4
    im = Image.new("L", ((n + 8) * s, (n + 8) * s), 255)
    px = im.load()
    for y in range(n):
        for x in range(n):
            if m[y][x] == "1":
                for a in range(s):
                    for b in range(s):
                        px[(x + 4) * s + a, (y + 4) * s + b] = 0
    r = zxingcpp.read_barcodes(im)
    got = r[0].text if r else None
    ok = got == c["t"]
    fails += not ok
    if not ok:
        print(f"FAIL {len(c['t'].encode())} bytes, version {(n - 17) // 4}: read {got!r:.60}")
print(f"{len(cases) - fails}/{len(cases)} QR codes read back")
sys.exit(1 if fails else 0)
