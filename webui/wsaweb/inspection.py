"""Settings, HTTPS inspection (proxy mode, opt-in): the inspection CA and who is inspected.

The CA is either made here (the box's own; its certificate is then put on the devices, for example by Group
Policy), or a subordinate CA signed by the organisation's own CA (Active Directory Certificate Services): the box
makes a key and a certificate request, the admin has it signed and pastes the certificate back. Either way the
private key is made on the box, stays in KEY (mode 600) and is never shown or downloaded.

CONF (JSON, 644; read by the filter): enabled, groups, exempt, built_in, log_paths, log_searches, bridge (also on the bridge, for
devices that do not use the proxy), the Microsoft 365 tenant restriction (m365_tenants and m365_context, or m365_policy for
v2; off while empty) and where the CA files are.
"""
import json
import os
import re
import subprocess
import tempfile
import time

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field

from .auth import admin_user, any_user, audit

ETC = os.environ.get("WSA_ETC", "/etc/wsa")
CONF = os.environ.get("WSA_INSPECT_CONF", os.path.join(ETC, "inspect.json"))
CERT = os.environ.get("WSA_INSPECT_CA", os.path.join(ETC, "inspect-ca.pem"))
KEY = os.environ.get("WSA_INSPECT_KEY", os.path.join(ETC, "inspect-ca.key"))
PENDING_KEY = KEY + ".pending"
PENDING_CSR = os.path.join(os.path.dirname(KEY), "inspect-ca.csr")
BANKING = os.environ.get("WSA_BANKING_LIST", "/var/lib/wsa/lists/banking.txt")
BRIDGE = os.environ.get("WSA_BRIDGE_CONF", os.path.join(ETC, "bridge"))
DEFAULTS = {"enabled": False, "groups": [], "exempt": [], "built_in": True, "log_paths": True, "log_searches": True,
            "bridge": False, "m365_tenants": [], "m365_context": "", "m365_policy": ""}
# the same list as the filter's (dnsfilter/src/inspect.rs BUILT_IN), shown on the page
BUILT_IN = ["windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com", "login.microsoftonline.com",
            "login.live.com", "login.windows.net", "msftconnecttest.com", "endpoint.security.microsoft.com",
            "wdcp.microsoft.com", "wdcpalt.microsoft.com", "smartscreen.microsoft.com", "smartscreen-prod.microsoft.com",
            "urs.microsoft.com", "data.microsoft.com", "dsp.mp.microsoft.com", "apple.com", "icloud.com", "mzstatic.com",
            "push.apple.com", "teams.microsoft.com", "skype.com", "zoom.us", "webex.com", "whatsapp.com",
            "whatsapp.net", "signal.org", "office.com", "office365.com", "office.net", "cloud.microsoft",
            "static.microsoft", "sharepoint.com", "onedrive.com", "officeapps.live.com", "teams.live.com",
            "teams.cdn.live.net", "graph.microsoft.com", "msauth.net", "msftauth.net", "edge.microsoft.com",
            "autodiscover-s.outlook.com", "enterpriseregistration.windows.net", "clientconfig.microsoftonline-p.net",
            "officeclient.microsoft.com"]
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")
GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
GUID_RE = re.compile(f"^{GUID}$")
POLICY_RE = re.compile(f"^{GUID}:{GUID}$")
NAME = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")

router = APIRouter(prefix="/api/settings/inspection")


def load() -> dict:
    d = json.loads(json.dumps(DEFAULTS))
    try:
        with open(CONF) as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            d.update({k: raw[k] for k in DEFAULTS if k in raw and type(raw[k]) is type(DEFAULTS[k])})
    except (OSError, ValueError):
        pass
    return d


def _write(path: str, text: str, mode: int) -> None:
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".inspect-")
    os.fchmod(fd, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def save(d: dict) -> None:
    # keys this page does not show (such as "http2", set by hand: see the admin guide) are kept as they are
    try:
        with open(CONF) as f:
            raw = json.load(f)
        kept = {k: v for k, v in raw.items() if k not in DEFAULTS} if isinstance(raw, dict) else {}
    except (OSError, ValueError):
        kept = {}
    _write(CONF, json.dumps({**kept, **{k: d[k] for k in DEFAULTS}, "ca_cert": CERT, "ca_key": KEY,
                             "banking": BANKING}, indent=1), 0o644)


def _read(path: str) -> str:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def _openssl(*args: str, data: str | None = None) -> str:
    try:
        r = subprocess.run(["openssl", *args], input=data, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise HTTPException(500, f"openssl: {e}")
    if r.returncode:
        raise HTTPException(422, (r.stderr.strip().splitlines() or ["openssl failed"])[-1])
    return r.stdout


def cert_info(pem: str) -> dict | None:
    if not pem.strip():
        return None
    out = _openssl("x509", "-noout", "-subject", "-issuer", "-enddate", "-fingerprint", "-sha256", "-nameopt",
                   "oneline", data=pem)
    f = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    subject, issuer = f.get("subject", "").strip(), f.get("issuer", "").strip()
    return {"subject": subject, "issuer": issuer, "expires": f.get("notAfter", "").strip(),
            "sha256": next((v.strip() for k, v in f.items() if "Fingerprint" in k), ""),
            "kind": "own" if subject == issuer else "subordinate"}


def _groups() -> list[str]:
    from .policy import _read as read_policy
    try:
        cfg, _ = read_policy()
    except HTTPException:
        return []
    return [g.get("name", "") for g in cfg.get("group", [])]


def _proxy_on() -> bool:
    from . import proxy
    return bool(proxy.load()["enabled"])


def _bridge_on() -> bool:
    """The filtering bridge is set up (wsa-bridge apply)."""
    try:
        with open(BRIDGE) as f:
            return any(line.strip().startswith("lan=") for line in f)
    except OSError:
        return False


def _banking() -> int:
    try:
        with open(BANKING) as f:
            return sum(1 for line in f if line.strip() and not line.startswith("#"))
    except OSError:
        return 0


def _subject(name: str) -> str:
    name = " ".join((name or "").split())[:60] or "Web filter"
    if any(c in name for c in "/\\=+,\"<>;"):
        raise HTTPException(422, "Use letters, numbers and spaces in the name.")
    return f"/CN={name} inspection CA/O={name}"


def blockpages(now: float | None = None, hours: int = 24) -> dict:
    """HTTPS block and warning pages the filter showed with the inspection CA on the box's own address (where
    blocked names point; blockhttps.rs logs them with "how": "blockpage") in the last day: how many, the last."""
    import time
    from .activity import STORE
    since = (now or time.time()) - hours * 3600
    n, last = 0, None
    for e in STORE.snapshot():
        if e.kind == "conn" and e.how == "blockpage" and e.t >= since and e.action in ("block", "warn"):
            n += 1
            last = e.t if last is None or e.t > last else last
    return {"count": n, "last": last, "hours": hours}


@router.get("")
def get_inspection(user: str = Depends(any_user)):
    d = load()
    try:
        shown = blockpages()
    except Exception as e:   # noqa: BLE001 - the page still shows the settings
        print(f"inspection: block pages: {e!r}", flush=True)
        shown = None
    return {**d, "ca": cert_info(_read(CERT)), "pending": bool(_read(PENDING_CSR)), "csr": _read(PENDING_CSR) or None,
            "available_groups": _groups(), "built_in_list": BUILT_IN, "banking_sites": _banking(),
            "proxy_on": _proxy_on(), "bridge_on": _bridge_on(), "blockpages": shown}


class InspectIn(BaseModel):
    enabled: bool = False
    groups: list[str] = Field(default_factory=list, max_length=100)
    exempt: list[str] = Field(default_factory=list, max_length=500)
    built_in: bool = True
    log_paths: bool = True
    log_searches: bool = True
    bridge: bool = False
    # Microsoft 365 tenant restriction (off while empty)
    m365_tenants: list[str] = Field(default_factory=list, max_length=50)
    m365_context: str = Field("", max_length=80)
    m365_policy: str = Field("", max_length=160)


def _tenants(d: dict) -> None:
    """Check and tidy the tenant restriction: v1 needs both the tenants and the context, v2 a tenant:policy pair."""
    ts = []
    for t in d["m365_tenants"]:
        t = t.strip().lower()
        if not t:
            continue
        if not (GUID_RE.match(t) or (NAME.match(t) and "." in t)):
            raise HTTPException(422, f"Not a tenant domain or ID: {t}")
        ts.append(t)
    d["m365_tenants"] = list(dict.fromkeys(ts))
    d["m365_context"] = d["m365_context"].strip().lower()
    d["m365_policy"] = d["m365_policy"].strip().lower()
    if d["m365_context"] and not GUID_RE.match(d["m365_context"]):
        raise HTTPException(422, "Your directory (tenant) ID looks like 8-4-4-4-12 hex digits.")
    if bool(d["m365_tenants"]) != bool(d["m365_context"]):
        raise HTTPException(422, "Tenant restriction needs both the allowed tenants and your directory (tenant) ID.")
    if d["m365_policy"] and not POLICY_RE.match(d["m365_policy"]):
        raise HTTPException(422, "Tenant restrictions v2 is your tenant ID and the policy ID, as TENANT:POLICY.")


def tenant_on(d: dict) -> bool:
    return bool((d["m365_tenants"] and d["m365_context"]) or d["m365_policy"])


@router.put("")
def put_inspection(body: InspectIn, user: str = Depends(admin_user)):
    d = body.model_dump()
    known = _groups()
    if any(g not in known for g in d["groups"]):
        raise HTTPException(422, "Pick groups from the Policy page's list.")
    if d["enabled"] and not _read(CERT):
        raise HTTPException(422, "Make or add the inspection CA first.")
    if d["enabled"] and not d["groups"]:
        raise HTTPException(422, "Choose which groups are inspected (devices that trust the CA).")
    ex = []
    for x in d["exempt"]:
        x = re.sub(r"^[a-z]+://", "", x.strip().lower()).split("/")[0].removeprefix("*.").strip(".")
        if not x:
            continue
        if not NAME.match(x):
            raise HTTPException(422, f"Not a site name: {x}")
        ex.append(x)
    d["exempt"] = list(dict.fromkeys(ex))
    d["groups"] = list(dict.fromkeys(d["groups"]))
    _tenants(d)
    before = load()
    save(d)
    changed = sorted(k for k in DEFAULTS if before[k] != d[k])
    if changed:
        audit(user, "settings", what="https-inspection", changed=changed,
              **{k: d[k] for k in changed if k in ("enabled", "groups", "log_paths", "log_searches", "bridge", "m365_tenants")})
    return get_inspection(user)


class CaIn(BaseModel):
    mode: str = Field(pattern="^(own|request)$")
    name: str = Field("", max_length=80)


@router.post("/ca")
def make_ca(body: CaIn, user: str = Depends(admin_user)):
    """A new key on the box: a CA of its own (10 years), or a request for the organisation's CA to sign."""
    if _read(CERT) and load()["enabled"]:
        raise HTTPException(409, "Turn inspection off before replacing its CA.")
    subject = _subject(body.name)
    with tempfile.TemporaryDirectory() as tmp:
        key = os.path.join(tmp, "k")
        _openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key)
        exts = ["-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign"]
        if body.mode == "own":
            pem = _openssl("req", "-new", "-x509", "-key", key, "-days", "3650", "-subj", subject, "-sha256",
                           *exts, "-addext", "subjectKeyIdentifier=hash")
            _write(KEY, _read(key), 0o600)
            _write(CERT, pem, 0o644)
            for p in (PENDING_KEY, PENDING_CSR):
                if os.path.exists(p):
                    os.unlink(p)
            audit(user, "settings", what="https-inspection", changed=["ca"], ca="own")
        else:
            csr = _openssl("req", "-new", "-key", key, "-subj", subject, "-sha256", *exts)
            _write(PENDING_KEY, _read(key), 0o600)
            _write(PENDING_CSR, csr, 0o644)
            audit(user, "settings", what="https-inspection", changed=["ca-request"])
    return get_inspection(user)


class SignedIn(BaseModel):
    pem: str = Field(max_length=64 * 1024)


@router.post("/ca/signed")
def add_signed(body: SignedIn, user: str = Depends(admin_user)):
    """The organisation's CA signed the request: the certificate (and any chain above it) goes with the key."""
    certs = PEM_RE.findall(body.pem or "")
    key = _read(PENDING_KEY)
    if not key:
        raise HTTPException(422, "There is no certificate request waiting. Make one first.")
    if not certs:
        raise HTTPException(422, "Paste the certificate as text (Base-64, starting with -----BEGIN CERTIFICATE-----).")
    with tempfile.TemporaryDirectory() as tmp:
        kp = os.path.join(tmp, "k")
        _write(kp, key, 0o600)
        mine = _openssl("pkey", "-in", kp, "-pubout").strip()
    # the box's own certificate first, then the rest of the chain as pasted
    ours = [c for c in certs if _openssl("x509", "-noout", "-pubkey", data=c).strip() == mine]
    certs = ours[:1] + [c for c in certs if c not in ours[:1]]
    first = certs[0]
    if not ours:
        raise HTTPException(422, "This certificate is not for the request made here (the keys differ). Paste the "
                                 "certificate your CA issued for this box's request.")
    text = _openssl("x509", "-noout", "-text", data=first)
    if "CA:TRUE" not in text:
        raise HTTPException(422, "This certificate cannot sign others (it is not a CA certificate). In Certificate "
                                 "Services, use the Subordinate Certification Authority template.")
    _write(KEY, key, 0o600)
    _write(CERT, "\n".join(c.strip() for c in certs) + "\n", 0o644)
    os.unlink(PENDING_KEY)
    os.unlink(PENDING_CSR)
    audit(user, "settings", what="https-inspection", changed=["ca"], ca="subordinate")
    return get_inspection(user)


@router.delete("/ca")
def remove_ca(user: str = Depends(admin_user)):
    d = load()
    d["enabled"] = False
    save(d)
    for p in (CERT, KEY, PENDING_KEY, PENDING_CSR):
        if os.path.exists(p):
            os.unlink(p)
    audit(user, "settings", what="https-inspection", changed=["ca"], ca="removed")
    return get_inspection(user)


def _download(text: str, name: str, mime: str) -> Response:
    if not text:
        raise HTTPException(404, "Nothing to download yet.")
    return Response(text, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"',
                                                    "Cache-Control": "no-store"})


@router.get("/ca.crt")
def ca_cert(user: str = Depends(any_user)):
    """The CA certificate only (the first one): what devices must trust. Never the key."""
    certs = PEM_RE.findall(_read(CERT))
    return _download(certs[-1] + "\n" if certs else "", f"inspection-ca-{time.strftime('%Y%m%d')}.crt",
                     "application/x-x509-ca-cert")


@router.get("/ca.csr")
def ca_request(user: str = Depends(any_user)):
    return _download(_read(PENDING_CSR), "inspection-ca-request.csr", "application/pkcs10")
