"""Code signing (Authenticode) for the Cairnstone Agent, with the customer's own certificate: usually a Code Signing
certificate from the domain's certificate server (AD CS), exported with its key as a .pfx and uploaded on Settings,
Agent. The key never leaves the box (root only, SIGN_DIR). Every agent program the box hands out (the download, and
the self-updates PCs fetch) is signed with it by osslsigncode, and signed again when the program or the certificate
changes.

Why: Windows, Defender, AppLocker and WDAC trust a program by its publisher; an unsigned program that watches windows
and takes screenshots gets flagged. And the agent only updates itself to a program signed by the same publisher as
itself (checked on the PC by Windows), so the box alone cannot push it something else.
"""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit

router = APIRouter(prefix="/api/agent/signing")
SIGN_DIR = os.environ.get("WSA_AGENT_SIGN_DIR", "/etc/wsa/agent-sign")
SIGNED_DIR = os.path.join(STATE_DIR, "agent-signed")
OSSLSIGNCODE = os.environ.get("WSA_OSSLSIGNCODE", "osslsigncode")
DEFAULT_TS = "http://timestamp.digicert.com"
CODE_SIGNING_OID = "1.3.6.1.5.5.7.3.3"
MAX_PFX = 64 << 10
_LOCK = threading.Lock()


def _meta() -> dict:
    try:
        with open(os.path.join(SIGN_DIR, "meta.json")) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def info() -> dict | None:
    """The certificate the box signs with (None: none uploaded)."""
    m = _meta()
    if not m.get("thumbprint") or not os.path.isfile(os.path.join(SIGN_DIR, "key.pem")):
        return None
    now = time.time()
    return {"subject": m.get("subject", ""), "issuer": m.get("issuer", ""), "not_after": m.get("not_after"),
            "thumbprint": m["thumbprint"], "expired": bool(m.get("not_after") and m["not_after"] < now),
            "expires_soon": bool(m.get("not_after") and now <= m["not_after"] < now + 30 * 86400),
            "timestamp": m.get("timestamp", DEFAULT_TS), "last_error": m.get("last_error", ""),
            "uploaded": m.get("uploaded")}


def parse_pfx(data: bytes, password: str) -> tuple[bytes, bytes, dict]:
    """(key PEM, certificate chain PEM, details) from a .pfx, or ValueError saying what is wrong."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.serialization import pkcs12
    try:
        key, cert, extra = pkcs12.load_key_and_certificates(data, password.encode() if password else None)
    except ValueError:
        raise ValueError("Could not open the file: wrong password, or not a .pfx with its private key.")
    except Exception as e:   # unsupported (old) encryption
        raise ValueError(f"Could not open the file ({type(e).__name__}). Export it again from Windows with "
                         "\"AES256-SHA256\" encryption.")
    if key is None or cert is None:
        raise ValueError("The file has no private key: export the certificate \"with the private key\".")
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if not any(u.dotted_string == CODE_SIGNING_OID for u in eku):
            raise ValueError
    except (x509.ExtensionNotFound, ValueError):
        raise ValueError("This certificate is not for code signing. Issue one from the Code Signing template.")
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    chain = cert.public_bytes(serialization.Encoding.PEM) + b"".join(
        c.public_bytes(serialization.Encoding.PEM) for c in (extra or []))
    details = {"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
               "not_after": int(cert.not_valid_after_utc.timestamp()),
               "thumbprint": cert.fingerprint(hashes.SHA1()).hex().upper()}
    return key_pem, chain, details


def _save(key_pem: bytes, chain: bytes, meta: dict) -> None:
    os.makedirs(SIGN_DIR, mode=0o700, exist_ok=True)
    os.chmod(SIGN_DIR, 0o700)
    for name, data in (("key.pem", key_pem), ("chain.pem", chain)):
        fd, tmp = tempfile.mkstemp(dir=SIGN_DIR, prefix=".up-")
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, os.path.join(SIGN_DIR, name))
    _put_meta(meta)


def _put_meta(meta: dict) -> None:
    fd, tmp = tempfile.mkstemp(dir=SIGN_DIR, prefix=".meta-")
    with os.fdopen(fd, "w") as f:
        json.dump(meta, f)
    os.replace(tmp, os.path.join(SIGN_DIR, "meta.json"))


def _run_sign(src: str, dst: str, ts: str) -> str:
    """Sign src into dst; returns "" or the error. A timestamp keeps the signature valid after the certificate
    expires; if the timestamp server cannot be reached the file is signed without one (and that is said)."""
    base = [OSSLSIGNCODE, "sign", "-certs", os.path.join(SIGN_DIR, "chain.pem"),
            "-key", os.path.join(SIGN_DIR, "key.pem"), "-h", "sha256", "-n", "Cairnstone Agent"]
    note = ""
    for with_ts in ([True, False] if ts else [False]):
        if os.path.exists(dst):
            os.unlink(dst)
        args = base + (["-ts", ts] if with_ts else []) + ["-in", src, "-out", dst]
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.SubprocessError) as e:
            return f"osslsigncode: {e}"
        if r.returncode == 0:
            return note
        out = (r.stderr or r.stdout).strip().splitlines()
        if with_ts:
            note = "signed without a timestamp (the timestamp server could not be reached)"
            continue
        return "signing failed: " + (out[-1] if out else f"exit {r.returncode}")
    return note


def signed(src: str, arch: str, version: str) -> tuple[str, dict] | None:
    """The signed copy of an agent program (made when missing or out of date), or None (no certificate, or signing
    failed: the error is kept for Settings, Agent)."""
    inf = info()
    if not inf or inf["expired"] or not os.path.isfile(src):
        return None
    st = os.stat(src)
    want = {"version": version, "thumbprint": inf["thumbprint"], "src_size": st.st_size, "src_mtime": int(st.st_mtime)}
    dst = os.path.join(SIGNED_DIR, f"wsa-agent-{arch}.exe")
    mpath = dst + ".json"
    with _LOCK:
        try:
            with open(mpath) as f:
                have = json.load(f)
            if all(have.get(k) == v for k, v in want.items()) and os.path.isfile(dst):
                return dst, have
        except (OSError, ValueError):
            pass
        os.makedirs(SIGNED_DIR, exist_ok=True)
        tmp = dst + ".tmp"
        err = _run_sign(src, tmp, inf["timestamp"])
        meta = _meta()
        if not os.path.isfile(tmp) or (err and not err.startswith("signed without")):
            meta["last_error"] = err or "signing failed"
            _put_meta(meta)
            return None
        meta["last_error"] = err
        _put_meta(meta)
        with open(tmp, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        os.replace(tmp, dst)
        have = {**want, "sha256": digest, "size": os.path.getsize(dst), "signed": int(time.time())}
        with open(mpath, "w") as f:
            json.dump(have, f)
        return dst, have


def forget_signed() -> None:
    shutil.rmtree(SIGNED_DIR, ignore_errors=True)


class Upload(BaseModel):
    pfx: str = Field(..., max_length=MAX_PFX * 2)   # base64
    password: str = Field("", max_length=200)
    timestamp: str = Field(DEFAULT_TS, max_length=200)


@router.put("")
def upload(body: Upload, user: str = Depends(admin_user)):
    try:
        data = base64.b64decode(body.pfx, validate=True)
    except ValueError:
        raise HTTPException(422, "Not a file the box can read.")
    if not data or len(data) > MAX_PFX:
        raise HTTPException(422, "The file is empty or too large for a certificate.")
    ts = body.timestamp.strip()
    if ts and not (ts.startswith("http://") or ts.startswith("https://")) or any(c.isspace() for c in ts):
        raise HTTPException(422, "Give the timestamp server as http://... (or leave it empty for none).")
    try:
        key_pem, chain, d = parse_pfx(data, body.password)
    except ValueError as e:
        raise HTTPException(422, str(e))
    if d["not_after"] < time.time():
        raise HTTPException(422, "This certificate has expired.")
    with _LOCK:
        _save(key_pem, chain, {**d, "timestamp": ts, "uploaded": int(time.time()), "by": user})
    forget_signed()
    audit(user, "agent-signing", subject=d["subject"], thumbprint=d["thumbprint"])
    return info()


@router.delete("")
def remove(user: str = Depends(admin_user)):
    with _LOCK:
        for n in ("key.pem", "chain.pem", "meta.json"):
            try:
                os.unlink(os.path.join(SIGN_DIR, n))
            except FileNotFoundError:
                pass
    forget_signed()
    audit(user, "agent-signing-removed")
    return {"ok": True}
