"""Every alert kind the box can raise has a title on the admin Wall screen page (app.js ALERT_TITLES) and on the
wall display (wall.js), so no raw kind name like "cert_rejected" is ever shown."""
import pathlib
import re

root = pathlib.Path(__file__).resolve().parents[1]
alerts = (root / "wsaweb" / "alerts.py").read_text()
kinds = set(re.findall(r'\bk == "([a-z_]+)"', alerts))
for group in re.findall(r'^    if k in \(([^)]*)\)', alerts, re.M):
    kinds |= set(re.findall(r'"([a-z_]+)"', group))
assert {"cert_rejected", "ca_missing", "ids_drops", "virus"} <= kinds, kinds

app = (root / "static" / "app.js").read_text()
block = app[app.index("const ALERT_TITLES = {"):]
block = block[:block.index("\n};")]
titled = set(re.findall(r"^\s+([a-z_]+): function", block, re.M)) | set(re.findall(r"\}, ([a-z_]+): function", block))
missing = sorted(kinds - titled)
assert not missing, f"app.js ALERT_TITLES lacks: {missing}"

wall = (root / "static" / "wall.js").read_text()
wall_kinds = set(re.findall(r"case '([a-z_]+)'", wall))
missing = sorted(kinds - wall_kinds)
assert not missing, f"wall.js lacks: {missing}"
print("all ok")
