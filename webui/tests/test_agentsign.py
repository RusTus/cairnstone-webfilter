#!/usr/bin/env python3
"""Agent part 4, box side: the code-signing certificate (agentsign.py), the signed program, and the self-updates
offered to PCs (agent.py). In-process, no server; needs osslsigncode. Usage: test_agentsign.py"""
import asyncio
import base64
import datetime
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
for d in ("state", "agent", "sign"):
    os.makedirs(os.path.join(tmp, d))
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1", WSA_AGENT_DIR=tmp + "/agent",
                  WSA_AGENT_SIGN_DIR=tmp + "/sign/agent-sign")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from wsaweb import agent, agentmsi, agentsign, auth  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def tiny_pe(tag: bytes) -> bytes:
    """A minimal valid Windows program (x64, one section): enough for osslsigncode to sign and check."""
    import struct
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3c, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = bytearray(0xF0)
    struct.pack_into("<HBB", opt, 0, 0x20B, 14, 0)
    struct.pack_into("<III", opt, 4, 0x200, 0, 0)
    struct.pack_into("<II", opt, 16, 0x1000, 0x1000)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<II", opt, 32, 0x1000, 0x200)
    struct.pack_into("<HHHHHH", opt, 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<IIII", opt, 56, 0x2000, 0x200, 0, 3)
    struct.pack_into("<QQQQ", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<I", opt, 108, 16)
    sec = struct.pack("<8sIIIIIIHHI", b".text", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    hdr = bytes(dos) + b"PE\0\0" + coff + bytes(opt) + sec
    return hdr + b"\0" * (0x200 - len(hdr)) + (b"\xc3" + tag).ljust(0x200, b"\0")


def cert(cn: str, code_signing: bool = True, days: int = 365):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Ltd")])
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=days)))
    b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING if code_signing
                                               else ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    c = b.sign(key, hashes.SHA256())
    return key, c


def pfx(key, c, password: str) -> str:
    enc = serialization.BestAvailableEncryption(password.encode()) if password else serialization.NoEncryption()
    return base64.b64encode(pkcs12.serialize_key_and_certificates(b"agent", key, c, None, enc)).decode()


def put_program(version: str, tag: bytes):
    with open(tmp + "/agent/wsa-agent-amd64.exe", "wb") as f:
        f.write(tiny_pe(tag))
    with open(tmp + "/agent/version", "w") as f:
        f.write(version + "\n")
    t = time.time() + (1 if version != "1.0.42" else 0)
    os.utime(tmp + "/agent/wsa-agent-amd64.exe", (t, t))


def verify(path: str, ca_pem: bytes) -> bool:
    with open(tmp + "/ca.pem", "wb") as f:
        f.write(ca_pem)
    r = subprocess.run(["osslsigncode", "verify", "-CAfile", tmp + "/ca.pem", "-in", path], capture_output=True, text=True)
    return r.returncode == 0


app = FastAPI()
app.include_router(agent.router)
app.include_router(agentsign.router)
app.include_router(agentmsi.router)
app.dependency_overrides[auth.current_user] = lambda: "admin1"
app.dependency_overrides[auth.admin_user] = lambda: "admin1"


async def wait_signed(arch="amd64"):
    for _ in range(100):
        if agent.signed_ready(arch):
            return True
        await asyncio.sleep(0.1)
    return False


async def main():
    put_program("1.0.42", b"one")
    key, good = cert("Example Agent Signing")
    good_pem = good.public_bytes(serialization.Encoding.PEM)
    tr = httpx.ASGITransport(app=app, client=("192.0.2.42", 50000))
    async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
        await c.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com"})
        g = (await c.get("/api/agent")).json()
        check("no certificate yet", g["signing"] is None and g["programs"]["amd64"]["signed"] is False
              and g["auto_update"] is True and g["latest"] == "1.0.42", g)

        # the .msi: this box's address and token inside, the program's version, unsigned without a certificate
        r = await c.get("/api/agent/msi")
        with open(tmp + "/a.msi", "wb") as f:
            f.write(r.content)
        ca = subprocess.run(["msiinfo", "export", tmp + "/a.msi", "CustomAction"], capture_output=True, text=True).stdout
        props = subprocess.run(["msiinfo", "export", tmp + "/a.msi", "Property"], capture_output=True, text=True).stdout
        check("an .msi for Group Policy", r.status_code == 200 and r.content[:4] == b"\xd0\xcf\x11\xe0", r.status_code)
        check("...it installs with this box's address and token",
              f"install --box https://filter.example.com --token {g['token']}" in ca and "uninstall --purge" in ca, ca)
        check("...version and upgrade code", "ProductVersion\t1.0.42" in props
              and agentmsi.UPGRADE_CODE.upper() in props.upper(), props)
        check("...not signed (no certificate)", not verify(tmp + "/a.msi", b""))
        check("package versions Windows Installer takes", agentmsi.msi_version("0.1.294") == "0.1.294"
              and agentmsi.msi_version("ci") == "0.0.0" and agentmsi.msi_version("1.300.2") == "0.0.0")

        st = await c.put("/api/agent/signing", json={"pfx": base64.b64encode(b"not a pfx").decode(), "password": "x"})
        check("not a .pfx: refused", st.status_code == 422, st.text)
        st = await c.put("/api/agent/signing", json={"pfx": pfx(key, good, "right"), "password": "wrong"})
        check("wrong password: refused", st.status_code == 422 and "password" in st.json()["detail"], st.text)
        k2, web = cert("filter.example.com", code_signing=False)
        st = await c.put("/api/agent/signing", json={"pfx": pfx(k2, web, "p"), "password": "p"})
        check("not a code-signing certificate: refused", st.status_code == 422 and "code signing" in st.json()["detail"], st.text)
        st = await c.put("/api/agent/signing", json={"pfx": pfx(key, good, "right"), "password": "right", "timestamp": "ftp://x"})
        check("a timestamp server that is not http(s): refused", st.status_code == 422)
        st = await c.put("/api/agent/signing", json={"pfx": pfx(key, good, "right"), "password": "right", "timestamp": ""})
        inf = st.json()
        check("the certificate is taken", st.status_code == 200 and "Example Agent Signing" in inf["subject"]
              and len(inf["thumbprint"]) == 40 and not inf["expired"], st.text)
        sd = tmp + "/sign/agent-sign"
        check("the key is root's only", oct(os.stat(sd).st_mode & 0o777) == "0o700"
              and oct(os.stat(sd + "/key.pem").st_mode & 0o777) == "0o600")

        # PCs: offered a signed update only, only when newer
        e = (await c.post("/api/agent/enrol", json={"computer": "PC-0042", "version": "1.0.41"},
                          headers={"X-WSA-Agent-Token": g["token"]})).json()
        h = {"X-WSA-Agent": e["id"], "X-WSA-Key": e["key"]}

        def rep(v, arch="amd64"):
            return {"computer": "PC-0042", "version": v, "arch": arch, "sessions": []}
        st = (await c.post("/api/agent/events", json=rep("1.0.41"), headers=h)).json()
        check("signing happens in the background, not in a PC's report", "update" not in st)
        check("...and is done shortly", await wait_signed())
        st = (await c.post("/api/agent/events", json=rep("1.0.41"), headers=h)).json()
        up = st.get("update") or {}
        check("an older agent is offered the update", up.get("version") == "1.0.42" and up.get("arch") == "amd64"
              and len(up.get("sha256", "")) == 64, st)
        for v, arch, why in (("1.0.42", "amd64", "the same version"), ("1.0.50", "amd64", "a newer one"),
                             ("dev", "amd64", "a developer build"), ("1.0.41", "arm64", "a program the box does not have")):
            st = (await c.post("/api/agent/events", json=rep(v, arch), headers=h)).json()
            check(f"no update for {why}", "update" not in st, st)

        r = await c.get("/api/agent/update/amd64", headers=h)
        check("the update download: the signed program, as offered", r.status_code == 200
              and hashlib.sha256(r.content).hexdigest() == up.get("sha256") and len(r.content) == up.get("size"))
        with open(tmp + "/dl.exe", "wb") as f:
            f.write(r.content)
        check("...signed with the uploaded certificate (osslsigncode verify)", verify(tmp + "/dl.exe", good_pem))
        check("...and is not the unsigned program", r.content != tiny_pe(b"one"))
        r = await c.get("/api/agent/update/amd64", headers={"X-WSA-Agent": e["id"], "X-WSA-Key": "wrong"})
        check("the update needs the PC's key", r.status_code == 401)
        r = await c.get("/api/agent/download/amd64")
        check("the admin download is the signed program too", hashlib.sha256(r.content).hexdigest() == up["sha256"])
        g = (await c.get("/api/agent")).json()
        check("Settings shows it signed", g["programs"]["amd64"]["signed"] is True and g["signing"]["subject"], g)

        st = await c.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com", "auto_update": False})
        st = (await c.post("/api/agent/events", json=rep("1.0.41"), headers=h)).json()
        check("updates turned off: none offered", "update" not in st)
        await c.put("/api/agent", json={"enabled": True, "box": "https://filter.example.com", "auto_update": True})

        # a new program from the box's own update: signed again
        put_program("1.0.43", b"two")
        st = (await c.post("/api/agent/events", json=rep("1.0.41"), headers=h)).json()
        check("a new program is not offered before it is signed", "update" not in st or st["update"]["version"] == "1.0.43")
        check("...it is signed again", await wait_signed())
        st = (await c.post("/api/agent/events", json=rep("1.0.42"), headers=h)).json()
        check("...then offered", (st.get("update") or {}).get("version") == "1.0.43"
              and st["update"]["sha256"] != up["sha256"], st)

        r = await c.get("/api/agent/msi")
        with open(tmp + "/b.msi", "wb") as f:
            f.write(r.content)
        check("with a certificate, the .msi is signed by it", r.status_code == 200 and verify(tmp + "/b.msi", good_pem))
        st2 = await c.post("/api/agent/token")
        g2 = (await c.get("/api/agent")).json()
        r = await c.get("/api/agent/msi")
        with open(tmp + "/c.msi", "wb") as f:
            f.write(r.content)
        ca = subprocess.run(["msiinfo", "export", tmp + "/c.msi", "CustomAction"], capture_output=True, text=True).stdout
        check("...a new token: a new package with it", st2.status_code == 200 and g2["token"] in ca and g["token"] not in ca)
        g["token"] = g2["token"]
        # another certificate (renewed): signed again with it
        key3, renewed = cert("Example Agent Signing")
        await c.put("/api/agent/signing", json={"pfx": pfx(key3, renewed, ""), "password": "", "timestamp": ""})
        check("a renewed certificate: signed again", await wait_signed())
        r = await c.get("/api/agent/download/amd64")
        with open(tmp + "/dl2.exe", "wb") as f:
            f.write(r.content)
        check("...with the new one", verify(tmp + "/dl2.exe", renewed.public_bytes(serialization.Encoding.PEM))
              and not verify(tmp + "/dl2.exe", good_pem))

        st = await c.delete("/api/agent/signing")
        check("the certificate can be removed", st.status_code == 200 and not os.path.exists(sd + "/key.pem"))
        st = (await c.post("/api/agent/events", json=rep("1.0.41"), headers=h)).json()
        check("no certificate: no updates offered (agents only take signed ones)", "update" not in st)
        r = await c.get("/api/agent/download/amd64")
        check("...and the download is the unsigned program", r.content == tiny_pe(b"two"))


if not shutil.which("osslsigncode") or not shutil.which("wixl"):
    print("FAIL osslsigncode or wixl is not installed")
    sys.exit(1)
asyncio.run(main())
shutil.rmtree(tmp, ignore_errors=True)
sys.exit(1 if fails else 0)
