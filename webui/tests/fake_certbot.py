#!/usr/bin/env python3
"""Stand-in for certbot in tests: "issues" a self-signed certificate for -d NAME into CONFIG/live/wsa-web, keeping
the key between runs like --reuse-key. A name starting with "fail." fails like a DNS challenge would."""
import json
import os
import subprocess
import sys

a = sys.argv[1:]


def opt(name, default=None):
    return a[a.index(name) + 1] if name in a else default


conf = opt("--config-dir", "/nonexistent")
live = os.path.join(conf, "live", opt("--cert-name"))
renewal = os.path.join(conf, "renewal", opt("--cert-name") + ".conf")
os.makedirs(conf, exist_ok=True)
with open(os.path.join(conf, "calls.jsonl"), "a") as f:
    f.write(json.dumps(a) + "\n")
if a[0] == "delete":
    os.remove(renewal)
    sys.exit(0)
assert a[0] == "certonly" and "--non-interactive" in a and "--reuse-key" in a
if "--manual" in a:   # GoDaddy: hooks instead of a DNS plugin
    assert "--manual-auth-hook" in a and "--manual-cleanup-hook" in a and opt("--preferred-challenges") == "dns"
else:
    creds = next(a[i + 1] for i, x in enumerate(a) if x.endswith("-credentials"))
    assert os.stat(creds).st_mode & 0o077 == 0, "credentials readable by others"
name = opt("-d")
if name.startswith("fail."):
    print(f"Certbot failed to authenticate some domains (authenticator: dns). Domain: {name}\nType: dns", file=sys.stderr)
    sys.exit(1)
# like certbot: the same name again, not due for renewal and no --force-renewal: nothing happens (exit 0)
names_file = os.path.join(live, "names")
if os.path.exists(names_file) and open(names_file).read() == name and "--force-renewal" not in a:
    print("Certificate not yet due for renewal; no action taken.")
    sys.exit(0)
os.makedirs(live, exist_ok=True)
os.makedirs(os.path.dirname(renewal), exist_ok=True)
open(names_file, "w").write(name)
staging = "--test-cert" in a
key = os.path.join(live, "privkey.pem")
if not os.path.exists(key):
    subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key],
                   check=True, capture_output=True)
subprocess.run(["openssl", "req", "-x509", "-new", "-key", key, "-days", "90",
                "-subj", ("/O=(STAGING) Fake Test CA" if staging else "/O=Fake CA") + "/CN=" + name,
                "-addext", "subjectAltName=DNS:" + name, "-out", os.path.join(live, "fullchain.pem")],
               check=True, capture_output=True)
open(renewal, "w").write("deploy_hook = " + opt("--deploy-hook") + "\nserver = https://acme-" +
                         ("staging-v02" if staging else "v02") + ".api.letsencrypt.org/directory\n")
print("Successfully received certificate.")
