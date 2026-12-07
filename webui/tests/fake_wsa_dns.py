#!/usr/bin/env python3
"""Stand-in for `wsa-dns --config FILE check` in tests where the Rust binary is not built: TOML must parse and
have groups with subnets. `away-filter OUT` copies the away filter the Rust tests wrote (away-filter.wxf here).
(Set WSA_DNS_BIN to the real binary to test against it.)"""
import json
import os
import shutil
import sys
import tomllib

try:
    cfg = tomllib.load(open(sys.argv[2], "rb"))
    assert cfg.get("group") and any(g.get("subnets") or g.get("ad_groups") for g in cfg["group"]), "no group has subnets or AD groups"
except Exception as e:
    print(f"config error: {e}", file=sys.stderr)
    sys.exit(1)
if sys.argv[3:4] == ["away-filter"]:
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "away-filter.wxf")
    shutil.copyfile(src, sys.argv[4])
    print(json.dumps({"names": 2003, "bytes": os.path.getsize(src), "categories": ["adult", "gambling", "games"]}))
    sys.exit(0)
print(f"config OK: {len(cfg['group'])} groups")
