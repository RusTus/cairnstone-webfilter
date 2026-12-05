#!/usr/bin/env python3
"""tools/wsa-acme-godaddy against a stand-in GoDaddy API (HTTPS, certificate verified against a test CA)."""
import http.server
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools", "wsa-acme-godaddy")
tmp = tempfile.mkdtemp()
fails = 0
state = {"records": [], "deny": False, "calls": []}
ZONES = {"example.com", "example.org"}   # example.org: registered here, DNS hosted elsewhere


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body=None):
        raw = json.dumps(body).encode() if body is not None else b""
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def handle_one(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        state["calls"].append((self.command, self.path, body))
        if self.headers.get("Authorization") != "sso-key gd_key_123456:gd_secret_123456":
            return self.reply(401, {"code": "UNABLE_TO_AUTHENTICATE"})
        if state["deny"]:
            return self.reply(403, {"code": "ACCESS_DENIED", "message": "Authenticated user is not allowed access"})
        parts = self.path.split("/")      # /v1/domains/ZONE[/records[/TXT/NAME]]
        zone = parts[3] if len(parts) > 3 else ""
        if zone not in ZONES:
            return self.reply(404, {"code": "NOT_FOUND"})
        if len(parts) == 4 and self.command == "GET":
            ns = ["ns1.dns-host.example", "ns2.dns-host.example"] if zone == "example.org" else \
                ["ns51.domaincontrol.com", "ns52.domaincontrol.com"]
            return self.reply(200, {"domain": zone, "nameServers": ns})
        if state.get("no_write") and self.command in ("PATCH", "DELETE"):
            return self.reply(404, {"code": "NOT_FOUND", "message": "Not Found"})
        if len(parts) == 5 and self.command == "PATCH":
            state["records"] += [dict(r, zone=zone) for r in body]
            return self.reply(200)
        if len(parts) == 7 and self.command == "GET":
            got = [r for r in state["records"] if r["name"] == parts[6]]
            return self.reply(200 if got else 404, got or {"code": "NOT_FOUND"})
        if len(parts) == 7 and self.command == "DELETE":
            state["records"] = [r for r in state["records"] if r["name"] != parts[6]]
            return self.reply(204)
        return self.reply(400, {"code": "BAD"})

    do_GET = do_PATCH = do_DELETE = handle_one


subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=127.0.0.1",
                "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", f"{tmp}/key.pem", "-out", f"{tmp}/cert.pem"],
               check=True, capture_output=True)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(f"{tmp}/cert.pem", f"{tmp}/key.pem")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
threading.Thread(target=srv.serve_forever, daemon=True).start()
ini = f"{tmp}/godaddy.ini"
with open(ini, "w") as f:
    f.write("key = gd_key_123456\nsecret = gd_secret_123456\n")
base = {**os.environ, "WSA_GODADDY_INI": ini, "WSA_GODADDY_API": f"https://127.0.0.1:{srv.server_port}",
        "WSA_GODADDY_WAIT": "0", "SSL_CERT_FILE": f"{tmp}/cert.pem"}


def run(*args, **env):
    p = subprocess.run([sys.executable, "-I", TOOL, *args], capture_output=True, text=True, timeout=60, env={**base, **env})
    return p.returncode, p.stdout + p.stderr


VAL = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
rc, out = run("check", "filter.office.example.com")
check("check: finds the zone and the record name", rc == 0 and "zone example.com" in out and "_acme-challenge.filter.office" in out, out)
check("check: writes a test record and removes it again", state["records"] == []
      and any(c[0] == "PATCH" for c in state["calls"]) and any(c[0] == "DELETE" for c in state["calls"]), state["calls"][-3:])
rc, out = run("check", "filter.example.org")
check("DNS hosted elsewhere is named, with its name servers", rc == 1 and "hosted elsewhere" in out
      and "ns1.dns-host.example" in out, out)
state["no_write"] = True
rc, out = run("check", "filter.example.com")
check("can read but not change records: found by the check, not by Let's Encrypt", rc == 1
      and "would not change the DNS records of example.com" in out, out)
state["no_write"] = False
rc, out = run("auth", CERTBOT_DOMAIN="filter.office.example.com", CERTBOT_VALIDATION=VAL)
check("auth: adds the TXT record in the right zone", rc == 0 and state["records"] == [
    {"type": "TXT", "name": "_acme-challenge.filter.office", "data": VAL, "ttl": 600, "zone": "example.com"}], (out, state["records"]))
rc, out = run("cleanup", CERTBOT_DOMAIN="filter.office.example.com", CERTBOT_VALIDATION=VAL)
check("cleanup: removes it", rc == 0 and state["records"] == [], (out, state["records"]))
rc, out = run("check", "filter.example.net")
check("a domain not in the account is explained", rc == 1 and "not in the GoDaddy account" in out, out)
with open(ini, "w") as f:
    f.write("key = gd_key_123456\nsecret = wrong_secret\n")
rc, out = run("check", "filter.example.com")
check("a wrong secret is explained", rc == 1 and "did not accept the key" in out, out)
with open(ini, "w") as f:
    f.write("key = gd_key_123456\nsecret = gd_secret_123456\n")
state["deny"] = True
rc, out = run("check", "filter.example.com")
check("an account GoDaddy keeps off its API is explained", rc == 1 and "refused this account" in out and "not allowed access" in out, out)
state["deny"] = False
rc, out = run("check", "filter.example.com", SSL_CERT_FILE="/nonexistent")
check("an unverifiable certificate is refused (TLS always verified)", rc == 1 and "cannot reach" in out, out)
rc, out = run("check", "filter.example.com", WSA_GODADDY_API="http://127.0.0.1:1")
check("plain http is refused", rc == 1 and "https" in out, out)
rc, out = run("auth", CERTBOT_DOMAIN="filter.example.com", CERTBOT_VALIDATION="x;rm -rf /")
check("a strange validation value is refused", rc == 1 and state["records"] == [], out)
srv.shutdown()
print("all GoDaddy checks passed" if not fails else f"{fails} GoDaddy checks failed")
sys.exit(1 if fails else 0)
