#!/usr/bin/env python3
"""Checks for tools/wsa-backup on a fake box (WSA_ROOT). Usage: python3 tests/test_backup.py"""
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "wsa-backup")
fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def run(*args, env=None):
    e = {**os.environ, "WSA_ROOT": root, **(env or {})}
    return subprocess.run([sys.executable, "-I", TOOL, *args], capture_output=True, text=True, env=e)


def put(path, text, mode=0o644):
    full = root + path
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as f:
        f.write(text)
    os.chmod(full, mode)


def read(path):
    with open(root + path) as f:
        return f.read()


def names(path):
    with tarfile.open(path) as t:
        return set(t.getnames())


tmp = tempfile.mkdtemp()
root = tmp + "/box"
FILTER = 'block_ipv4 = "192.0.2.1"\nblock_ipv6 = "2001:db8::1"\n\n[[group]]\nname = "Everyone"\ndeny = ["a.example"]\n'
put("/etc/wsa/filter.toml", FILTER)
put("/etc/wsa/lists.conf", "malware=on\n")
put("/etc/wsa/web.pem", "KEY AND CERT\n", 0o600)
put("/etc/wsa/assistant.json", '{"key": "sk-test-secret"}', 0o600)
put("/etc/wsa/inspect-ca.pem", "CA CERT\n")
put("/etc/wsa/inspect-ca.key", "CA KEY\n", 0o600)
put("/etc/wsa/acme/cloudflare.ini", "dns_cloudflare_api_token = test\n", 0o600)
put("/etc/wsa/bridge", "wan=eth1\nlan=eth2\nconfirmed=yes\n")
put("/etc/wsa/guard.toml", "[bypass]\nenabled = true\n")
put("/etc/wsa/build", "branch=main\ninstalled=2026-12-01T00:00:00Z\n")
put("/var/lib/wsa/web/devices.json", '{"192.0.2.10": "Printer"}')
put("/var/lib/wsa/web/sync.json", '{"token": "x"}')
put("/var/lib/wsa/web/sessions.json", '{}')
# a stand-in filter that refuses settings containing INVALID
put("/usr/local/sbin/wsa-dns", "#!/bin/sh\ngrep -q INVALID \"$2\" && { echo 'bad setting' >&2; exit 1; }\necho v1\n", 0o755)
put("/usr/local/lib/wsa/web/wsaweb/main.py", "VERSION = 1\n")
put("/usr/local/lib/wsa/venv/bin/python3", "venv\n", 0o755)
put("/etc/wsa/agent-sign/key.pem", "signing key\n")
put("/etc/systemd/system/wsa-dns.service", "[Service]\nExecStart=v1\n")
put("/etc/systemd/system/other.service", "not ours\n")

# ---- backups ----
r = run("create", tmp + "/plain.tar.gz")
check("create", r.returncode == 0, r.stderr)
n = names(tmp + "/plain.tar.gz")
check("settings are in it", {"files/etc/wsa/filter.toml", "files/etc/wsa/web.pem", "files/etc/wsa/acme/cloudflare.ini",
                              "files/var/lib/wsa/web/devices.json", "manifest.json"} <= n, n)
check("this box's own things are not (ports, hardware, Sites membership, sessions)",
      not n & {"files/etc/wsa/bridge", "files/etc/wsa/guard.toml", "files/var/lib/wsa/web/sync.json",
               "files/var/lib/wsa/web/sessions.json"}, n)
check("inspection CA: the certificate, but not its key without a passphrase",
      "files/etc/wsa/inspect-ca.pem" in n and "files/etc/wsa/inspect-ca.key" not in n, n)
check("the backup file is private (0600)", oct(os.stat(tmp + "/plain.tar.gz").st_mode & 0o777) == "0o600")

r = run("create", tmp + "/enc.bin", "--passphrase-env", "PW", env={"PW": "correct horse"})
with open(tmp + "/enc.bin", "rb") as f:
    blob = f.read()
check("with a passphrase it is encrypted", r.returncode == 0 and blob[:8] == b"Salted__" and b"sk-test" not in blob)
r = run("restore", tmp + "/enc.bin")
check("an encrypted backup needs its passphrase", r.returncode == 3 and "passphrase" in r.stderr, r.stderr)
r = run("restore", tmp + "/enc.bin", "--passphrase-env", "PW", env={"PW": "wrong"})
check("a wrong passphrase is refused", r.returncode == 3 and "wrong passphrase" in r.stderr, r.stderr)

# the box changes (and, as if restored onto a replacement box, has another management address)
put("/etc/wsa/filter.toml", FILTER.replace("192.0.2.1", "198.51.100.7").replace("a.example", "b.example"))
put("/var/lib/wsa/web/devices.json", '{}')
os.remove(root + "/etc/wsa/acme/cloudflare.ini")
os.remove(root + "/etc/wsa/inspect-ca.key")
r = run("restore", tmp + "/enc.bin", "--passphrase-env", "PW", env={"PW": "correct horse"})
out = json.loads(r.stdout or "{}")
check("restore", r.returncode == 0 and "/etc/wsa/filter.toml" in out.get("restored", []), r.stderr)
f = read("/etc/wsa/filter.toml")
check("the saved policy is back", '"a.example"' in f and "b.example" not in f, f)
check("...but the box keeps its own block address", 'block_ipv4 = "198.51.100.7"' in f, f)
check("device names are back", "Printer" in read("/var/lib/wsa/web/devices.json"))
check("files of a restored folder are back, private",
      os.path.exists(root + "/etc/wsa/acme/cloudflare.ini")
      and oct(os.stat(root + "/etc/wsa/acme/cloudflare.ini").st_mode & 0o777) == "0o600")
check("inspection CA key: in a backup with a passphrase, restored private",
      read("/etc/wsa/inspect-ca.key") == "CA KEY\n" and oct(os.stat(root + "/etc/wsa/inspect-ca.key").st_mode & 0o777) == "0o600")
check("secrets restored private (0600)", oct(os.stat(root + "/etc/wsa/assistant.json").st_mode & 0o777) == "0o600")
check("the hardware settings are untouched", "enabled = true" in read("/etc/wsa/guard.toml"))
lst = json.loads(run("list").stdout)
before = [b for b in lst["backups"] if b["kind"] == "before-restore"]
check("the settings from before the restore were saved first", len(before) == 1 and before[0]["id"] == out["saved_before"], lst)
with tarfile.open(root + "/var/lib/wsa/backups/" + before[0]["file"]) as t:
    check("...and hold what was there", "b.example" in t.extractfile("files/etc/wsa/filter.toml").read().decode())
log = read("/systemctl.log")
check("the filter reloads with the restored settings", "reload-or-restart wsa-dns.service" in log, log)


def evil(path, members):
    with tarfile.open(path, "w:gz") as t:
        for name, data in members:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        m = json.dumps({"format": 1, "files": []}).encode()
        ti = tarfile.TarInfo("manifest.json")
        ti.size = len(m)
        t.addfile(ti, io.BytesIO(m))


evil(tmp + "/e1.tgz", [("files/etc/passwd", b"root::0:0::/:/bin/sh\n")])
r = run("restore", tmp + "/e1.tgz")
check("a file outside the settings is refused", r.returncode == 3 and "unexpected item" in r.stderr, r.stderr)
evil(tmp + "/e2.tgz", [("files/etc/wsa/../shadow", b"x")])
check("a path with .. is refused", run("restore", tmp + "/e2.tgz").returncode == 3)
evil(tmp + "/e3.tgz", [("files/etc/wsa/filter.toml", b"INVALID = 1\n")])
before_f = read("/etc/wsa/filter.toml")
r = run("restore", tmp + "/e3.tgz")
check("filter settings the filter rejects are refused, nothing changed",
      r.returncode == 3 and "not valid" in r.stderr and read("/etc/wsa/filter.toml") == before_f, r.stderr)
# a crafted backup must not run code as root or move the filter's files (security audit)
ids_before = read("/etc/wsa/ids.conf") if os.path.exists(root + "/etc/wsa/ids.conf") else None
for i, (what, members, msg) in enumerate([
        ("ids.conf with LD_PRELOAD", [("files/etc/wsa/ids.conf", b'LD_PRELOAD=/etc/wsa/acme/x.so\nHOME_NET="[10.0.0.0/8]"\n')],
         "unexpected line"),
        ("ids.conf with a non-network", [("files/etc/wsa/ids.conf", b'HOME_NET="[10.0.0.0/8,$(id)]"\n')], "unexpected line"),
        ("identify.conf with other settings", [("files/etc/wsa/identify.conf", b"enabled=yes\nPATH=/tmp\n")], "unexpected line"),
        ("any file name under acme/", [("files/etc/wsa/acme/x.so", b"\x7fELF")], "unexpected item"),
        ("a logo that is not a picture", [("files/etc/wsa/branding-logo", b"<svg onload=alert(1)>")], "not a PNG"),
        ("filter.toml moving its log", [("files/etc/wsa/filter.toml", b'log_file = "/root/.bashrc"\n')], "own files"),
        ("filter.toml with a list outside the lists folder",
         [("files/etc/wsa/filter.toml", b'[[list]]\ncategory = "x"\npath = "/etc/shadow"\n')], "outside the lists"),
        ]):
    evil(f"{tmp}/s{i}.tgz", members)
    r = run("restore", f"{tmp}/s{i}.tgz")
    check(f"refused: {what}", r.returncode == 3 and msg in r.stderr, r.stderr)
check("...and nothing was written", not os.path.exists(root + "/etc/wsa/acme/x.so")
      and (read("/etc/wsa/ids.conf") if ids_before is not None else None) == ids_before)
evil(tmp + "/ok.tgz", [("files/etc/wsa/ids.conf", b'# x\nHOME_NET="[10.0.0.0/8,2001:db8::/32]"\n'),
                       ("files/etc/wsa/identify.conf", b"# x\nenabled=yes\n"),
                       ("files/etc/wsa/branding-logo", b"\x89PNG\r\n\x1a\n0000")])
r = run("restore", tmp + "/ok.tgz")
check("good IDS, identify and logo settings still restore", r.returncode == 0, r.stderr)
with open(tmp + "/junk", "wb") as f:
    f.write(b"hello")
check("a file that is not a backup is refused", run("restore", tmp + "/junk").returncode == 3)

# ---- previous versions (updates) ----
r = run("snapshot")
check("snapshot before an update", r.returncode == 0, r.stderr)
sn = names(root + "/var/lib/wsa/rollback/" + os.path.basename(json.loads(r.stdout)["file"]))
check("...holds programs, our units and settings", {"files/usr/local/sbin/wsa-dns", "files/usr/local/lib/wsa/web/wsaweb/main.py",
                                                    "files/etc/systemd/system/wsa-dns.service", "files/etc/wsa/bridge"} <= sn, sn)
check("...but not the Python environment or other units",
      not any(x.startswith("files/usr/local/lib/wsa/venv") for x in sn) and "files/etc/systemd/system/other.service" not in sn)
check("...or the agent code-signing key", not any(x.startswith("files/etc/wsa/agent-sign") for x in sn))
# the update
put("/usr/local/sbin/wsa-dns", "#!/bin/sh\necho v2\n", 0o755)
put("/usr/local/lib/wsa/web/wsaweb/main.py", "VERSION = 2\n")
put("/usr/local/lib/wsa/web/wsaweb/added.py", "new in v2\n")
put("/etc/systemd/system/wsa-dns.service", "[Service]\nExecStart=v2\n")
put("/etc/wsa/build", "branch=main\ninstalled=2026-12-02T00:00:00Z\n")
os.remove(root + "/systemctl.log")
r = run("rollback")
check("rollback", r.returncode == 0, r.stderr)
check("the previous programs are back", "v1" in read("/usr/local/sbin/wsa-dns") and "VERSION = 1" in read("/usr/local/lib/wsa/web/wsaweb/main.py"))
check("...executable", os.access(root + "/usr/local/sbin/wsa-dns", os.X_OK))
check("files the update added are gone", not os.path.exists(root + "/usr/local/lib/wsa/web/wsaweb/added.py"))
check("the previous unit is back; others untouched", "v1" in read("/etc/systemd/system/wsa-dns.service")
      and read("/etc/systemd/system/other.service") == "not ours\n")
check("the Python environment is untouched", os.path.exists(root + "/usr/local/lib/wsa/venv/bin/python3"))
check("the agent code-signing key is kept", read("/etc/wsa/agent-sign/key.pem") == "signing key\n")
check("the build info is the previous one", "2026-12-01" in read("/etc/wsa/build"))
log = read("/systemctl.log")
check("services reloaded and restarted", log.startswith("daemon-reload") and "restart wsa-dns.service" in log
      and "restart wsa-web.service" in log, log)
check("a bad version id is refused", run("rollback", "../x").returncode != 0)
for _ in range(4):
    run("snapshot")
    time.sleep(1.05)  # (ids are per second)
check("at most 3 previous versions kept", len(json.loads(run("list").stdout)["versions"]) <= 3)
sys.exit(1 if fails else 0)
