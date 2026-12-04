#!/usr/bin/env python3
"""Stand-in for smartctl in tests: prints $FAKE_SMART_DIR/<disk>.json for `smartctl -j ... /dev/<disk>`."""
import os
import sys

dev = os.path.basename(sys.argv[-1])
try:
    print(open(os.path.join(os.environ["FAKE_SMART_DIR"], dev + ".json")).read())
except OSError:
    print('{"smartctl": {"exit_status": 2}}')
    sys.exit(2)
