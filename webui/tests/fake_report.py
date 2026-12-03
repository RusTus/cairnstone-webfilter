#!/usr/bin/env python3
"""wsa-report for the dev server: the real tool, on a fake 410-like machine (tests/report_fixture.py)."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests"))
from report_fixture import APPLIANCE_NICS, H110, TOOL, box, env_for  # noqa: E402

tmp = os.environ["FAKE_REPORT_DIR"]
if not os.path.exists(os.path.join(tmp, "dmi")):
    box(tmp, H110, APPLIANCE_NICS)
sys.exit(subprocess.run([sys.executable, "-I", TOOL, *sys.argv[1:]], env=env_for(tmp)).returncode)
