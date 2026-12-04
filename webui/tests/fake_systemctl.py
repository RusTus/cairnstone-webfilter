#!/usr/bin/env python3
"""Stand-in for systemctl in tests: keeps unit states in FAKE_SYSTEMCTL_STATE. Starting wsa-ids-update copies
FAKE_RULES_SRC to WSA_IDS_RULES (a rule download) and then starts wsa-ids if it is enabled, like the real unit."""
import json
import os
import shutil
import sys

path = os.environ["FAKE_SYSTEMCTL_STATE"]
try:
    st = json.load(open(path))
except (OSError, ValueError):
    st = {"enabled": {}, "active": {}}
a = [x for x in sys.argv[1:] if x not in ("--no-block", "-q")]
now = "--now" in a
a = [x for x in a if x != "--now"]
cmd, units = a[0], a[1:]
rules = os.environ.get("WSA_IDS_RULES", "")


def start(u):
    if u == "wsa-ids-update.service":
        shutil.copy(os.environ["FAKE_RULES_SRC"], rules)
        if st["enabled"].get("wsa-ids.service"):
            start("wsa-ids.service")
    elif u == "wsa-ids.service":
        st["active"][u] = os.path.exists(rules)   # ConditionPathExists
    else:
        st["active"][u] = True


rc, out = 0, []
for u in units:
    if cmd == "enable":
        st["enabled"][u] = True
        if now:
            start(u)
    elif cmd == "disable":
        st["enabled"][u] = False
        if now:
            st["active"][u] = False
    elif cmd in ("start", "restart", "reload-or-restart"):
        start(u)
        if cmd == "restart":
            st.setdefault("restarted", []).append(u)
    elif cmd == "stop":
        st["active"][u] = False
    elif cmd == "is-active":
        on = st["active"].get(u, False)
        out.append("active" if on else "inactive")
        rc = rc or (0 if on else 3)
    elif cmd == "is-enabled":
        on = st["enabled"].get(u, False)
        out.append("enabled" if on else "disabled")
        rc = rc or (0 if on else 1)
    elif cmd == "is-failed":
        out.append("inactive")
        rc = 1
json.dump(st, open(path, "w"))
print("\n".join(out))
sys.exit(rc)
