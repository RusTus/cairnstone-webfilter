"""The box's own certificate for the web interface: built-in self-signed, Let's Encrypt (DNS-01) or uploaded.

Let's Encrypt runs certbot with a DNS plugin (Cloudflare or RFC 2136; GoDaddy through wsa-acme-godaddy hooks), because the box is usually not reachable
from the internet. certbot keeps the same key at each renewal (--reuse-key), so the domain controller script,
which pins the public key, keeps working. Renewals come from certbot's own timer; its deploy hook
(wsa-cert-deploy) writes the new certificate and restarts the web interface.
DNS credentials are kept root-only in ACME_DIR and never sent back to the browser.
"""
import calendar
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import current_user

CERT = os.environ.get("WSA_WEB_CERT", "/etc/wsa/web.pem")
BUILTIN = os.environ.get("WSA_BUILTIN_CERT", "/etc/wsa/web-builtin.pem")
ACME_DIR = os.environ.get("WSA_ACME_DIR", "/etc/wsa/acme")
LE_DIR = os.environ.get("WSA_LE_DIR", "/etc/letsencrypt")
CERTBOT = os.environ.get("WSA_CERTBOT", "certbot")
DEPLOY = os.environ.get("WSA_CERT_DEPLOY", "/usr/local/sbin/wsa-cert-deploy")
GODADDY = os.environ.get("WSA_ACME_GODADDY", "/usr/local/sbin/wsa-acme-godaddy")
RESTART = os.environ.get("WSA_WEB_RESTART", "systemd-run --on-active=3 --collect systemctl restart wsa-web.service").split()
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
LINEAGE = "wsa-web"
NAME = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")
EMAIL = re.compile(r"[^@\s\"'<>]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,63}")
ALGS = ("hmac-sha256", "hmac-sha512", "hmac-sha384", "hmac-sha224", "hmac-sha1", "hmac-md5")

router = APIRouter(prefix="/api/cert")
_LOCK = threading.Lock()
_job: dict = {"running": False}


# ---- reading certificates ----
def _der_items(b: bytes, i: int, end: int):
    """(tag, start, length) of each DER item between i and end."""
    while i < end:
        tag, ln = b[i], b[i + 1]
        i += 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(b[i:i + n], "big")
            i += n
        yield tag, i, ln
        i += ln


def _first(b: bytes, i: int, end: int):
    return next(_der_items(b, i, end))


def key_pin(der: bytes) -> str:
    """SHA-256 of the certificate's public key bits (what .NET's X509Certificate.GetPublicKey() returns)."""
    _, s, ln = _first(der, 0, len(der))           # Certificate
    _, s, ln = _first(der, s, s + ln)              # tbsCertificate
    items = list(_der_items(der, s, s + ln))
    if items[0][0] == 0xA0:                        # [0] version
        items = items[1:]
    _, s, ln = items[5]                            # subjectPublicKeyInfo (after serial, alg, issuer, validity, subject)
    bits = list(_der_items(der, s, s + ln))[1]
    return hashlib.sha256(der[bits[1] + 1:bits[1] + bits[2]]).hexdigest().upper()


def _pem_certs(text: str) -> list[bytes]:
    import base64
    return [base64.b64decode("".join(m.split())) for m in
            re.findall(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text, re.S)]


def pin(path: str = CERT) -> str | None:
    try:
        with open(path) as f:
            certs = _pem_certs(f.read())
        return key_pin(certs[0]) if certs else None
    except (OSError, ValueError, IndexError, StopIteration):
        return None


def describe(path: str = CERT) -> dict | None:
    """Names, issuer and expiry of the first certificate in a PEM file (via openssl)."""
    try:
        out = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-subject", "-issuer", "-enddate",
                              "-nameopt", "RFC2253", "-ext", "subjectAltName"],
                             capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode:
        return None
    info: dict = {"names": []}
    for line in out.stdout.splitlines():
        line = line.strip()
        if line.startswith("subject="):
            info["subject"] = line[8:].strip()
        elif line.startswith("issuer="):
            info["issuer"] = line[7:].strip()
        elif line.startswith("notAfter="):
            try:
                info["not_after"] = calendar.timegm(time.strptime(line[9:].strip(), "%b %d %H:%M:%S %Y %Z"))
            except ValueError:
                pass
        elif line.startswith(("DNS:", "IP Address:")):
            info["names"] += [x.strip().split(":", 1)[1] for x in line.split(",")]
    cn = re.search(r"CN=([^,]+)", info.get("subject", ""))
    if not info["names"] and cn:
        info["names"] = [cn[1]]
    info["self_signed"] = info.get("subject") == info.get("issuer")
    return info


# ---- settings ----
def _settings_file() -> str:
    return os.path.join(ACME_DIR, "settings.json")


def _settings() -> dict:
    try:
        with open(_settings_file()) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _save_settings(s: dict) -> None:
    _write(_settings_file(), json.dumps(s, indent=1))


def _audit(user: str, what: dict) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": "certificate", **what}) + "\n")
    except OSError:
        pass


def _restart() -> None:
    try:
        subprocess.run(RESTART, capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _forget_lineage() -> None:
    """Stop renewing the Let's Encrypt certificate (otherwise a renewal would put it back)."""
    if os.path.isdir(os.path.join(LE_DIR, "renewal")) and os.path.exists(os.path.join(LE_DIR, "renewal", LINEAGE + ".conf")):
        try:
            subprocess.run([CERTBOT, "delete", "--non-interactive", "--config-dir", LE_DIR, "--cert-name", LINEAGE],
                           capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _install(pem: str) -> None:
    if os.path.exists(CERT):
        shutil.copy2(CERT, CERT + ".bak")
    _write(CERT, pem)


# ---- API ----
@router.get("")
def get_cert(user: str = Depends(current_user)):
    s = _settings()
    cur = describe() or {}
    cur["pin"] = pin()
    cur["kind"] = s.get("kind", "builtin")
    r2 = s.get("rfc2136", {})
    with _LOCK:
        job = {k: v for k, v in _job.items()}
    return {"current": cur, "job": job,
            "letsencrypt": {"name": s.get("name", ""), "email": s.get("email", ""), "provider": s.get("provider", "cloudflare"),
                            "staging": bool(s.get("staging")),
                            "cloudflare": {"saved": os.path.exists(os.path.join(ACME_DIR, "cloudflare.ini"))},
                            "godaddy": {"saved": os.path.exists(os.path.join(ACME_DIR, "godaddy.ini"))},
                            "rfc2136": {"server": r2.get("server", ""), "port": r2.get("port", 53),
                                        "key_name": r2.get("key_name", ""), "algorithm": r2.get("algorithm", "hmac-sha256"),
                                        "saved": os.path.exists(os.path.join(ACME_DIR, "rfc2136.ini"))}}}


class LetsEncrypt(BaseModel):
    name: str = Field(max_length=253)
    email: str = Field("", max_length=254)
    provider: str
    staging: bool = False
    token: str = Field("", max_length=200)          # Cloudflare API token
    server: str = Field("", max_length=253)         # RFC 2136
    port: int = Field(53, ge=1, le=65535)
    key_name: str = Field("", max_length=253)
    secret: str = Field("", max_length=200)         # RFC 2136 TSIG secret, or GoDaddy API secret
    gd_key: str = Field("", max_length=200)         # GoDaddy API key
    algorithm: str = "hmac-sha256"


def _credentials(r: LetsEncrypt) -> tuple[str, list[str]]:
    """Write the DNS plugin's credentials file; return it and certbot's plugin arguments."""
    if r.provider == "cloudflare":
        path = os.path.join(ACME_DIR, "cloudflare.ini")
        tok = r.token.strip()
        if tok:
            if not re.fullmatch(r"[A-Za-z0-9_\-]{20,200}", tok):
                raise HTTPException(422, "The Cloudflare API token does not look right (letters, numbers, - and _).")
            _write(path, f"dns_cloudflare_api_token = {tok}\n")
        elif not os.path.exists(path):
            raise HTTPException(422, "Give a Cloudflare API token (Zone, DNS, Edit for this zone).")
        return path, ["--dns-cloudflare", "--dns-cloudflare-credentials", path, "--dns-cloudflare-propagation-seconds", "30"]
    if r.provider == "rfc2136":
        path = os.path.join(ACME_DIR, "rfc2136.ini")
        server, key = r.server.strip(), r.key_name.strip().rstrip(".")
        if not re.fullmatch(r"[A-Za-z0-9.:\-]{1,253}", server):
            raise HTTPException(422, "DNS server: give its address or name.")
        if not re.fullmatch(r"[A-Za-z0-9._\-]{1,253}", key):
            raise HTTPException(422, "TSIG key name: letters, numbers, dots, - and _.")
        if r.algorithm not in ALGS:
            raise HTTPException(422, "Unknown TSIG algorithm.")
        sec = r.secret.strip()
        if sec and not re.fullmatch(r"[A-Za-z0-9+/=]{8,200}", sec):
            raise HTTPException(422, "The TSIG secret should be base64 (as in the key file).")
        if not sec:
            try:
                with open(path) as f:
                    sec = re.search(r"^dns_rfc2136_secret = (\S+)$", f.read(), re.M)[1]
            except (OSError, TypeError):
                raise HTTPException(422, "Give the TSIG secret.")
        _write(path, f"dns_rfc2136_server = {server}\ndns_rfc2136_port = {r.port}\ndns_rfc2136_name = {key}\n"
                     f"dns_rfc2136_secret = {sec}\ndns_rfc2136_algorithm = {r.algorithm.upper()}\n")
        return path, ["--dns-rfc2136", "--dns-rfc2136-credentials", path, "--dns-rfc2136-propagation-seconds", "30"]
    if r.provider == "godaddy":
        path = os.path.join(ACME_DIR, "godaddy.ini")
        key, sec = r.gd_key.strip(), r.secret.strip()
        if key or sec:
            if not re.fullmatch(r"[A-Za-z0-9_]{8,200}", key) or not re.fullmatch(r"[A-Za-z0-9_]{8,200}", sec):
                raise HTTPException(422, "Give both the GoDaddy API key and secret (letters, numbers and _).")
            _write(path, f"key = {key}\nsecret = {sec}\n")
        elif not os.path.exists(path):
            raise HTTPException(422, "Give a GoDaddy API key and secret (developer.godaddy.com, Production).")
        return path, ["--manual", "--preferred-challenges", "dns",
                      "--manual-auth-hook", f"{GODADDY} auth", "--manual-cleanup-hook", f"{GODADDY} cleanup"]
    raise HTTPException(422, "DNS provider must be cloudflare, godaddy or rfc2136.")


def _godaddy_check(name: str) -> None:
    """Does the saved GoDaddy key work for this name's zone? (Answers in seconds; certbot would take minutes.)"""
    try:
        p = subprocess.run([GODADDY, "check", name], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HTTPException(502, f"Could not check the GoDaddy key ({e}).")
    if p.returncode != 0:
        msg = (p.stderr.strip() or p.stdout.strip() or "the key did not work").splitlines()[-1]
        raise HTTPException(422, msg[:400])


def _lineage_is_staging() -> bool:
    """Does the Let's Encrypt certificate on the box come from the test (staging) service?"""
    try:
        with open(os.path.join(LE_DIR, "renewal", LINEAGE + ".conf")) as f:
            return "staging" in f.read()
    except OSError:
        return False


def _run(args: list[str], name: str, user: str, staging: bool = False) -> None:
    env = {**os.environ, "WSA_NO_RESTART": "1", "WSA_WEB_CERT": CERT}
    ok, msg, tail = False, "", []
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=600, env=env)
        tail = (p.stdout + p.stderr).strip().splitlines()[-15:]
        if p.returncode == 0:
            live = os.path.join(LE_DIR, "live", LINEAGE)
            # certbot skips the deploy hook when the certificate is not yet due for renewal; deploy anyway.
            d = subprocess.run([DEPLOY], capture_output=True, text=True, timeout=30, env={**env, "RENEWED_LINEAGE": live})
            ok = d.returncode == 0 and pin() is not None
            msg = "Certificate installed. The web interface restarts in a few seconds." if ok else \
                "certbot succeeded but the certificate could not be put in place: " + (d.stderr.strip() or "unknown error")
            if ok and not staging and "STAGING" in ((describe(CERT) or {}).get("issuer") or "").upper():
                ok = False
                msg = "Let's Encrypt kept the test certificate instead of issuing a real one. Try again; if it stays, send us the details below."
        else:
            msg = "Let's Encrypt did not issue the certificate. See the details below."
    except subprocess.TimeoutExpired:
        msg = "certbot took longer than 10 minutes and was stopped."
    except OSError as e:
        msg = f"Cannot run {os.path.basename(e.filename or 'certbot')} ({e.strerror})."
    if ok:
        s = _settings()
        s["kind"] = "letsencrypt"
        _save_settings(s)
    _audit(user, {"what": "letsencrypt", "name": name, "ok": ok})
    with _LOCK:
        _job.update(running=False, ok=ok, message=msg, log=tail, finished=int(time.time()))
    if ok:
        _restart()


@router.post("/letsencrypt")
def letsencrypt(r: LetsEncrypt, user: str = Depends(current_user)):
    name = r.name.strip().lower().rstrip(".")
    if not NAME.fullmatch(name):
        raise HTTPException(422, "Give the box's full name, like filter.example.com.")
    email = r.email.strip()
    if email and not EMAIL.fullmatch(email.lower()):
        raise HTTPException(422, "That email address does not look right.")
    with _LOCK:
        if _job.get("running"):
            raise HTTPException(409, "A certificate request is already running.")
        _job.clear()
        _job.update(running=True, started=int(time.time()), name=name)
    try:
        _, plugin = _credentials(r)
        if r.provider == "godaddy":
            _godaddy_check(name)
    except HTTPException:
        with _LOCK:
            _job.clear()
            _job["running"] = False
        raise
    s = _settings()
    s.update(name=name, email=email, provider=r.provider, staging=r.staging)
    if r.provider == "rfc2136":
        s["rfc2136"] = {"server": r.server.strip(), "port": r.port, "key_name": r.key_name.strip().rstrip("."),
                        "algorithm": r.algorithm}
    _save_settings(s)
    args = [CERTBOT, "certonly", "--non-interactive", "--agree-tos", "--config-dir", LE_DIR, "--cert-name", LINEAGE,
            "-d", name, "--key-type", "ecdsa", "--reuse-key", "--deploy-hook", DEPLOY, *plugin]
    args += ["--email", email] if email else ["--register-unsafely-without-email"]
    if r.staging:
        args.append("--test-cert")
    elif _lineage_is_staging():
        # from the test certificate to a real one: certbot would keep the test one (not due for renewal yet)
        args.append("--force-renewal")
    threading.Thread(target=_run, args=(args, name, user, r.staging), daemon=True).start()
    return {"ok": True, "running": True}


class Upload(BaseModel):
    cert: str = Field(max_length=65536)
    key: str = Field(max_length=16384)


@router.post("/upload")
def upload(u: Upload, user: str = Depends(current_user)):
    cert, key = u.cert.strip(), u.key.strip()
    if not _pem_certs(cert):
        raise HTTPException(422, "The certificate must be in PEM form (-----BEGIN CERTIFICATE-----).")
    if not re.search(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----", key) or "ENCRYPTED" in key:
        raise HTTPException(422, "The key must be an unencrypted PEM private key (-----BEGIN PRIVATE KEY-----).")
    pem = key + "\n" + cert + "\n"
    fd, tmp = tempfile.mkstemp()
    try:
        with os.fdopen(fd, "w") as f:
            f.write(pem)
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(tmp)
        except ssl.SSLError:
            raise HTTPException(422, "The key does not belong to the certificate, or one of them is damaged.")
        info = describe(tmp)
        if not info or info.get("not_after", 0) < time.time():
            raise HTTPException(422, "This certificate has expired.")
    finally:
        os.unlink(tmp)
    _forget_lineage()
    _install(pem)
    s = _settings()
    s["kind"] = "own"
    _save_settings(s)
    _audit(user, {"what": "upload", "names": info["names"][:5]})
    threading.Thread(target=_restart, daemon=True).start()
    return {"ok": True, "current": info}


@router.post("/builtin")
def builtin(user: str = Depends(current_user)):
    try:
        with open(BUILTIN) as f:
            pem = f.read()
    except OSError:
        raise HTTPException(500, "The built-in certificate is missing.")
    _forget_lineage()
    _install(pem)
    s = _settings()
    s["kind"] = "builtin"
    _save_settings(s)
    _audit(user, {"what": "builtin"})
    threading.Thread(target=_restart, daemon=True).start()
    return {"ok": True}
