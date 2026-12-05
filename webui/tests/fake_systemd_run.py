#!/usr/bin/env python3
"""Stand-in for systemd-run in tests: runs the command at once, with the --setenv=K=V variables (other options ignored)."""
import os
import subprocess
import sys

env, cmd = dict(os.environ), []
for a in sys.argv[1:]:
    if cmd:
        cmd.append(a)
    elif a.startswith("--setenv="):
        k, _, v = a[len("--setenv="):].partition("=")
        env[k] = v
    elif not a.startswith("-"):
        cmd.append(a)
sys.exit(subprocess.run(cmd, env=env).returncode)
