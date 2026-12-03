#!/usr/bin/env python3
"""Backup page API checks (see tests/test_webui.sh): the real wsa-backup on a fake box (WSA_ROOT).
Usage: test_backup_api.py URL ROOT LOGDIR"""
import base64
import http.cookiejar
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

url, root, logdir = sys.argv[1:4]
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
fails = 0
TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools", "wsa-backup")


def raw(method, path, body=None):
    req = urllib.request.Request(url + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(req) as r:
            return r.status, r.read(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers


def call(method, path, body=None):
    st, b, _ = raw(method, path, body)
    try:
        return st, json.loads(b)
    except ValueError:
        return st, {}


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def put(path, text):
    os.makedirs(os.path.dirname(root + path), exist_ok=True)
    with open(root + path, "w") as f:
        f.write(text)


put("/etc/wsa/filter.toml", 'block_ipv4 = "192.0.2.1"\n[[group]]\nname = "Everyone"\ndeny = ["kept.example"]\n')
put("/var/lib/wsa/web/devices.json", '{"192.0.2.10": "Printer"}')
put("/etc/wsa/build", "branch=main\ninstalled=2026-12-01T00:00:00Z\n")
put("/usr/local/sbin/wsa-lists", "v1\n")

call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, s = call("GET", "/api/backup")
check("backup page data", st == 200 and s["backups"] == [] and s["versions"] == [] and s["build"].get("branch") == "main", s)
check("a short passphrase is refused", call("POST", "/api/backup/download", {"passphrase": "short"})[0] == 422)
st, plain, h = raw("POST", "/api/backup/download", {"passphrase": ""})
check("download", st == 200 and plain[:2] == b"\x1f\x8b" and 'filename="filter-settings-' in h["Content-Disposition"]
      and h["Content-Disposition"].endswith('.tar.gz"'), (st, h.get("Content-Disposition")))
st, enc, h = raw("POST", "/api/backup/download", {"passphrase": "correct horse"})
check("download, encrypted", st == 200 and enc[:8] == b"Salted__" and h["Content-Disposition"].endswith('.enc"'))

put("/etc/wsa/filter.toml", 'block_ipv4 = "192.0.2.1"\n[[group]]\nname = "Everyone"\ndeny = ["changed.example"]\n')
st, r = call("POST", "/api/backup/restore", {"data": base64.b64encode(enc).decode(), "passphrase": "wrong one"})
check("restore with a wrong passphrase is refused", st == 422 and "passphrase" in r["detail"].lower(), r)
st, r = call("POST", "/api/backup/restore", {"data": base64.b64encode(b"not a backup").decode()})
check("a file that is not a backup is refused", st == 422, r)
st, r = call("POST", "/api/backup/restore", {"data": "%%%"})
check("a broken upload is refused", st == 422, r)
st, r = call("POST", "/api/backup/restore", {"data": base64.b64encode(enc).decode(), "passphrase": "correct horse"})
check("restore an uploaded backup", st == 200 and "/etc/wsa/filter.toml" in r["restored"], r)
check("...the settings are back", "kept.example" in open(root + "/etc/wsa/filter.toml").read())

st, s = call("GET", "/api/backup")
kept = [b for b in s["backups"] if b["kind"] == "before-restore"]
check("the settings from before were kept on the box", len(kept) == 1, s)
st, b, _ = raw("GET", "/api/backup/file/" + kept[0]["file"])
check("a kept backup can be downloaded", st == 200 and b[:2] == b"\x1f\x8b")
check("only kept backups can be downloaded", raw("GET", "/api/backup/file/..%2F..%2Fetc%2Fwsa%2Ffilter.toml")[0] == 404)
check("make one now", call("POST", "/api/backup/now")[0] == 200)
auto = [b for b in call("GET", "/api/backup")[1]["backups"] if b["kind"] == "auto"]
check("...listed", len(auto) == 1, auto)
put("/etc/wsa/filter.toml", 'block_ipv4 = "192.0.2.1"\n[[group]]\nname = "Everyone"\ndeny = ["again.example"]\n')
st, r = call("POST", "/api/backup/restore", {"id": "auto-" + auto[0]["id"]})
check("restore a kept backup", st == 200 and "kept.example" in open(root + "/etc/wsa/filter.toml").read(), r)
check("an unknown kept backup", call("POST", "/api/backup/restore", {"id": "auto-20000101-000000"})[0] == 404)

# previous versions
subprocess.run([sys.executable, "-I", TOOL, "snapshot"], env={**os.environ, "WSA_ROOT": root}, check=True,
               capture_output=True)
st, s = call("GET", "/api/backup")
check("previous version listed, with its build", len(s["versions"]) == 1 and s["versions"][0]["build"].get("branch") == "main", s)
put("/usr/local/sbin/wsa-lists", "v2\n")
check("a bad version id is refused", call("POST", "/api/backup/rollback", {"id": "x; reboot"})[0] == 422)
check("an unknown version", call("POST", "/api/backup/rollback", {"id": "20000101-000000"})[0] == 404)
st, r = call("POST", "/api/backup/rollback", {"id": s["versions"][0]["id"]})
check("go back to it", st == 200 and open(root + "/usr/local/sbin/wsa-lists").read() == "v1\n", r)
log = open(logdir + "/admin.jsonl").read()
check("all of it is in the admin log", all(f'"what": "{w}"' in log for w in ("download", "restore", "backup now", "rollback"))
      and "correct horse" not in log)
sys.exit(1 if fails else 0)
