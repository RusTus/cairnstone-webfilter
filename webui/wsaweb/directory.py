"""Settings, Directory: the organisation's Active Directory (or another LDAP directory).

Used for: signing in to this web interface with directory accounts (an administrators group and a help desk group),
looking up a signed-in person's groups when the domain controller script did not send them (policy groups by AD
group), and finding group names on the Policy page.

The connection is always encrypted and checked: LDAPS (636) or StartTLS (389), the server's certificate must chain to
a trusted authority (Debian's, or the organisation's own CA pasted here) and carry the server's name. Plain LDAP is not
offered: passwords would cross the network readable.

Settings in CONF (JSON, mode 600: it holds the service account's password, which is never sent back to the browser).
Tests: WSA_LDAP_MOCK names a JSON file of directory entries {dn: {attribute: value(s)}}; ldap3's offline mock serves
them (no network, no TLS).
"""
import json
import os
import re
import ssl
import subprocess
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import admin_user, audit, current_user

CONF = os.environ.get("WSA_DIRECTORY_CONF", "/etc/wsa/directory.json")
MOCK = os.environ.get("WSA_LDAP_MOCK", "")
DEFAULTS = {"kind": "ad", "servers": [], "security": "ldaps", "base": "", "bind_user": "", "bind_password": "",
            "ca": "", "signin": False, "admin_groups": [], "viewer_groups": [], "lookup_groups": False}
GROUP_CLASSES = "(|(objectClass=group)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))"
MAX_GROUPS = 500
CACHE_SECS = 3600

router = APIRouter(prefix="/api/directory")
_lock = threading.Lock()
_cache: dict[str, tuple[float, list[str]]] = {}


class Problem(Exception):
    """Something the administrator can act on (shown as it is)."""


try:
    import ldap3
    from ldap3.utils.conv import escape_filter_chars
except ImportError:  # python3-ldap3 (install.sh); without it the tab says so
    ldap3 = None


# ---- settings ----
def load() -> dict:
    d = dict(DEFAULTS)
    try:
        with open(CONF) as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            d.update({k: raw[k] for k in DEFAULTS if k in raw and isinstance(raw[k], type(DEFAULTS[k]))})
    except (OSError, ValueError):
        pass
    return d


def save(d: dict) -> None:
    os.makedirs(os.path.dirname(CONF) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CONF) or ".", prefix=".directory-")  # 0600
    with os.fdopen(fd, "w") as f:
        json.dump({k: d[k] for k in DEFAULTS}, f, indent=1)
    os.replace(tmp, CONF)
    with _lock:
        _cache.clear()


def configured(d: dict | None = None) -> bool:
    d = d or load()
    return bool(d["servers"] and d["bind_user"] and d["bind_password"])


def domain_of(base: str) -> str:
    """dc=school,dc=local -> school.local"""
    return ".".join(m.group(1) for m in re.finditer(r"(?i)\bdc=([^,]+)", base)).lower()


# ---- certificates (the CA list pasted on the tab) ----
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")


def ca_info(pem: str) -> list[dict]:
    """Subject, expiry and SHA-256 fingerprint of each certificate, so the administrator can compare them."""
    out = []
    for c in PEM_RE.findall(pem or ""):
        try:
            r = subprocess.run(["openssl", "x509", "-noout", "-subject", "-enddate", "-fingerprint", "-sha256",
                                "-nameopt", "oneline"], input=c, capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            r = None
        if not r or r.returncode:
            raise Problem("One of the certificates could not be read.")
        f = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
        out.append({"subject": f.get("subject", "").strip(), "expires": f.get("notAfter", "").strip(),
                    "sha256": next((v.strip() for k, v in f.items() if "Fingerprint" in k), "")})
    return out


def clean_ca(text: str) -> str:
    """Only the PEM certificates (a .cer exported as Base-64 is PEM); anything else is refused."""
    text = (text or "").strip()
    if not text:
        return ""
    certs = PEM_RE.findall(text)
    if not certs:
        raise Problem("Paste the certificate as text (Base-64, starting with -----BEGIN CERTIFICATE-----).")
    ca_info("\n".join(certs))
    return "\n".join(c.strip() for c in certs) + "\n"


# ---- the connection ----
class _Tls(ldap3.Tls if ldap3 else object):
    """Python's own checks: the chain to a trusted authority and the server's name (check_hostname)."""

    def __init__(self, host: str, ca: str):
        super().__init__(validate=ssl.CERT_REQUIRED)
        self.ctx = ssl.create_default_context()
        if ca:
            self.ctx.load_verify_locations(cadata=ca)
        # Many organisations' own CAs issue certificates that Python 3.13's extra-strict mode rejects (for example
        # no Authority Key Identifier). The chain, the expiry and the name are still checked in full.
        self.ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        self.host = host

    def wrap_socket(self, connection, do_handshake=False):
        connection.socket = self.ctx.wrap_socket(connection.socket, server_side=False, do_handshake_on_connect=True,
                                                 server_hostname=self.host)


def _host_port(s: str, security: str) -> tuple[str, int]:
    m = re.fullmatch(r"\[?([^\]]+?)\]?(?::(\d+))?", s.strip())
    host, port = m.group(1), m.group(2)
    return host, int(port) if port else (636 if security == "ldaps" else 389)


def _mock_conn(user: str, password: str):
    srv = ldap3.Server("mock")
    c = ldap3.Connection(srv, user=user, password=password, client_strategy=ldap3.MOCK_SYNC, raise_exceptions=False)
    with open(MOCK) as f:
        entries = json.load(f)
    for dn, attrs in entries.items():
        c.strategy.add_entry(dn, attrs)
    return c


def _err(e: Exception) -> str:
    s = str(e)
    if isinstance(e, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in s or "certificate verify failed" in s:
        why = getattr(e, "verify_message", "") or s
        if "hostname" in why.lower() or "ip address mismatch" in why.lower():
            return ("The server's certificate is not for this name: use the name on its certificate (usually the "
                    "domain controller's full name, like dc1.school.local).")
        return ("The server's certificate is not trusted (" + why + "). Paste your organisation's certificate "
                "authority below.")
    if "timed out" in s or "timeout" in s.lower():
        return "No answer (timed out). Is the name right, and is the port open from this box?"
    if "Name or service not known" in s or "getaddrinfo" in s or "No address" in s:
        return "This name is unknown to the box's DNS."
    if "refused" in s:
        return "The server refused the connection on this port."
    return s or e.__class__.__name__


def connect(d: dict, server: str, user: str, password: str):
    """An open, bound connection to one server, or Problem. A wrong password gives Problem('wrong password')."""
    if not password:
        raise Problem("No password.")  # an empty password would be an anonymous bind, which 'succeeds'
    if MOCK:
        c = _mock_conn(user, password)
        if not c.bind():
            raise Problem("wrong password")
        return c
    if ldap3 is None:
        raise Problem("The LDAP library is missing (python3-ldap3). Run the installer again.")
    host, port = _host_port(server, d["security"])
    srv = ldap3.Server(host, port=port, use_ssl=d["security"] == "ldaps", tls=_Tls(host, d["ca"]),
                       get_info=ldap3.DSA, connect_timeout=5)
    c = ldap3.Connection(srv, user=user, password=password, raise_exceptions=False, read_only=True,
                         receive_timeout=10, auto_referrals=False)
    try:
        c.open()
        if d["security"] == "starttls" and not c.start_tls():
            raise Problem("The server does not offer StartTLS. Use LDAPS (port 636).")
    except Problem:
        raise
    except Exception as e:  # ldap3 wraps socket and TLS errors in its own classes
        cause = e.__context__ if isinstance(e.__context__, ssl.SSLError) else e
        raise Problem(_err(cause))
    if not c.bind():
        r = c.result or {}
        c.unbind()
        if r.get("result") == 49:
            raise Problem("wrong password")
        raise Problem(r.get("message") or r.get("description") or "The server refused the sign-in.")
    return c


def service(d: dict | None = None):
    """A connection as the service account to the first server that answers; (connection, base DN)."""
    d = d or load()
    if not configured(d):
        raise Problem("The directory is not set up (Settings, Directory).")
    last = None
    for s in d["servers"]:
        try:
            c = connect(d, s, d["bind_user"], d["bind_password"])
            return c, base_of(c, d)
        except Problem as e:
            last = e
    raise Problem(f"No directory server answered: {last}")


def base_of(c, d: dict) -> str:
    if d["base"]:
        return d["base"]
    info = getattr(c.server, "info", None)
    other = getattr(info, "other", None) or {}
    for k in ("defaultNamingContext", "namingContexts"):
        v = other.get(k)
        if v:
            return v[0]
    raise Problem("The base DN could not be found by itself: fill it in (like DC=school,DC=local).")


def _user_filter(d: dict, name: str) -> str:
    name = name.strip()
    if "\\" in name:  # DOMAIN\user
        name = name.split("\\", 1)[1]
    if "@" in name and d["kind"] == "ad":
        return f"(&(objectClass=user)(|(userPrincipalName={escape_filter_chars(name)})" \
               f"(sAMAccountName={escape_filter_chars(name.split('@', 1)[0])})))"
    name = name.split("@", 1)[0]
    if d["kind"] == "ad":
        return f"(&(objectClass=user)(sAMAccountName={escape_filter_chars(name)}))"
    return f"(&(|(objectClass=person)(objectClass=inetOrgPerson)(objectClass=posixAccount))(uid={escape_filter_chars(name)}))"


def _first(entry, attr: str) -> str:
    v = entry["attributes"].get(attr)
    if isinstance(v, list):
        v = v[0] if v else ""
    return str(v or "")


def find_user(c, base: str, d: dict, name: str) -> dict | None:
    """{dn, name, uid}: exactly one match, or None."""
    if not re.fullmatch(r"[\w.\-@\\$ ]{1,128}", name or ""):
        return None
    c.search(base, _user_filter(d, name), attributes=["sAMAccountName", "uid", "cn", "displayName"], size_limit=2)
    hits = [e for e in c.response or [] if e.get("type", "searchResEntry") == "searchResEntry" and e.get("dn")]
    if len(hits) != 1:
        return None
    e = hits[0]
    uid = _first(e, "sAMAccountName") or _first(e, "uid") or name.split("@", 1)[0].split("\\")[-1]
    return {"dn": e["dn"], "uid": uid, "name": _first(e, "displayName") or _first(e, "cn") or uid}


def groups_of(c, base: str, dn: str, uid: str = "", dns: set | None = None) -> list[str]:
    """The names (cn) of every group the entry is in, nested groups included."""
    seen: dict[str, str] = {}
    todo = [dn]
    first = True
    while todo and len(seen) < MAX_GROUPS:
        cur = todo.pop()
        f = f"(|(member={escape_filter_chars(cur)})(uniqueMember={escape_filter_chars(cur)})"
        if first and uid:
            f += f"(memberUid={escape_filter_chars(uid)})"
        first = False
        c.search(base, f"(&{GROUP_CLASSES}{f}))", attributes=["cn"], size_limit=MAX_GROUPS)
        for e in c.response or []:
            g = e.get("dn")
            if g and e.get("type", "searchResEntry") == "searchResEntry" and g.lower() not in seen:
                seen[g.lower()] = _first(e, "cn")
                todo.append(g)
    if dns is not None:
        dns.update(seen)  # (the groups' full names, lower-cased, for roles pinned to one group: see sign_in)
    return sorted({n for n in seen.values() if n}, key=str.lower)


# ---- uses ----
def groups_for(name: str) -> list[str] | None:
    """A person's groups by user name (for policy groups), cached an hour; None when unknown or not set up."""
    key = name.strip().lower()
    with _lock:
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < CACHE_SECS:
            return hit[1]
    try:
        c, base = service()
        try:
            u = find_user(c, base, load(), name)
            gs = groups_of(c, base, u["dn"], u["uid"]) if u else None
        finally:
            c.unbind()
    except Problem:
        return None
    if gs is not None:
        with _lock:
            if len(_cache) > 5000:
                _cache.clear()
            _cache[key] = (time.time(), gs)
    return gs


def sign_in(name: str, password: str) -> tuple[str, str] | None:
    """(identity, role) for a directory account in the administrators or help desk groups, else None.
    The identity is uid@domain, so it never clashes with one of the box's own accounts."""
    d = load()
    if not d["signin"] or not configured(d) or not password or not (d["admin_groups"] or d["viewer_groups"]):
        return None
    try:
        c, base = service(d)
    except Problem:
        return None
    try:
        u = find_user(c, base, d, name)
        if not u:
            return None
        server = c.server.host if not MOCK else d["servers"][0]
        try:
            connect(d, server, u["dn"], password).unbind()  # the person's own password, checked by the directory
        except Problem:
            return None
        dns: set = set()
        gs = {g.lower() for g in groups_of(c, base, u["dn"], u["uid"], dns)}
    finally:
        c.unbind()
    role = role_for(d, gs, dns)
    if not role:
        return None
    # always name@domain, so a directory name never clashes with an account on the box ("root"); a base without
    # dc= parts (o=corp) gets "directory" as its domain
    dom = domain_of(base) or "directory"
    return f"{u['uid']}@{dom}".lower(), role


def check_person(name: str, password: str) -> dict | None:
    """Any directory account with its own password (the sign-in page for devices the domain does not know):
    {uid, name, domain, groups}, or None when the name or password is wrong. Problem when the directory is not set
    up or does not answer."""
    d = load()
    if not configured(d):
        raise Problem("The directory is not set up (Settings, Directory).")
    if not password or len(password) > 256:
        return None
    c, base = service(d)
    try:
        u = find_user(c, base, d, name)
        if not u:
            return None
        server = c.server.host if not MOCK else d["servers"][0]
        try:
            connect(d, server, u["dn"], password).unbind()  # the person's own password, checked by the directory
        except Problem:
            return None
        gs = groups_of(c, base, u["dn"], u["uid"])
    finally:
        c.unbind()
    dom = (domain_of(base) or "").split(".")[0].upper()
    return {"uid": u["uid"], "name": u["name"], "domain": dom, "groups": gs}


def role_for(d: dict, names: set[str], dns: set[str]) -> str | None:
    """The role a person's groups give. A group given by its full name (CN=Box admins,OU=IT,DC=...) means exactly
    that group; a short name means any group called that under the base, which anyone allowed to create groups
    there could copy."""
    def member(wanted: list[str]) -> bool:
        return any((re.sub(r",\s+", ",", w.lower()) in dns) if "=" in w else (w.lower() in names) for w in wanted)
    return "admin" if member(d["admin_groups"]) else "viewer" if member(d["viewer_groups"]) else None


def is_directory_user(user: str) -> bool:
    return "@" in user


# ---- API ----
def _public(d: dict) -> dict:
    out = {k: v for k, v in d.items() if k != "bind_password"}
    out["has_password"] = bool(d["bind_password"])
    out["available"] = ldap3 is not None
    try:
        out["ca_info"] = ca_info(d["ca"])
    except Problem:
        out["ca_info"] = []
    return out


@router.get("")
def get_directory(user: str = Depends(current_user)):
    return _public(load())


class DirIn(BaseModel):
    kind: str = "ad"
    servers: list[str] = Field(default_factory=list, max_length=10)
    security: str = "ldaps"
    base: str = Field("", max_length=300)
    bind_user: str = Field("", max_length=300)
    bind_password: str = Field("", max_length=300)  # empty: keep the saved one
    ca: str = Field("", max_length=60000)
    signin: bool = False
    admin_groups: list[str] = Field(default_factory=list, max_length=20)
    viewer_groups: list[str] = Field(default_factory=list, max_length=20)
    lookup_groups: bool = False


def _clean(body: DirIn) -> dict:
    d = load()
    if body.kind not in ("ad", "ldap") or body.security not in ("ldaps", "starttls"):
        raise HTTPException(422, "Pick from the lists.")
    servers = []
    for s in (x.strip() for x in body.servers):
        if not s:
            continue
        if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}(:\d{1,5})?|\[[0-9A-Fa-f:]+\](:\d{1,5})?", s):
            raise HTTPException(422, f"Not a server name: {s}")
        servers.append(s)
    base = " ".join(body.base.split())
    if base and not re.fullmatch(r"(?i)[a-z]+=[^,]+(,\s*[a-z]+=[^,]+)*", base):
        raise HTTPException(422, "The base DN looks like DC=school,DC=local.")
    try:
        ca = clean_ca(body.ca)
    except Problem as e:
        raise HTTPException(422, str(e))
    groups = lambda xs: sorted({" ".join(x.split()) for x in xs if x.strip()}, key=str.lower)  # noqa: E731
    new = {"kind": body.kind, "servers": servers, "security": body.security, "base": base,
           "bind_user": body.bind_user.strip(), "bind_password": body.bind_password or d["bind_password"], "ca": ca,
           "signin": body.signin, "admin_groups": groups(body.admin_groups), "viewer_groups": groups(body.viewer_groups),
           "lookup_groups": body.lookup_groups}
    if not new["bind_user"]:
        new["bind_password"] = ""
    if (new["signin"] or new["lookup_groups"]) and not configured(new):
        raise HTTPException(422, "Fill in the servers and the service account first.")
    if new["signin"] and not (new["admin_groups"] or new["viewer_groups"]):
        raise HTTPException(422, "Name the administrators group (or the help desk group) for directory sign-in.")
    return new


@router.put("")
def put_directory(body: DirIn, user: str = Depends(admin_user)):
    before = load()
    new = _clean(body)
    save(new)
    changed = sorted(k for k in DEFAULTS if before[k] != new[k])
    audit(user, "settings", what="directory", changed=changed)
    return _public(new)


@router.post("/test")
def test(body: DirIn, user: str = Depends(admin_user)):
    """Try the settings on the form (not saved yet) against every server, step by step."""
    d = _clean(DirIn(**{**body.model_dump(), "signin": False, "lookup_groups": False}))
    if not d["servers"]:
        raise HTTPException(422, "List at least one server.")
    out = []
    for s in d["servers"]:
        r = {"server": s, "ok": False, "steps": []}
        out.append(r)
        try:
            c = connect(d, s, d["bind_user"], d["bind_password"])
        except Problem as e:
            msg = str(e)
            if msg == "wrong password":
                r["steps"].append({"ok": True, "what": "Connected, the certificate checked"})
                msg = "The service account's name or password is wrong (or the account is locked or expired)."
            r["steps"].append({"ok": False, "what": msg})
            continue
        try:
            r["steps"].append({"ok": True, "what": "Connected, the certificate checked" + (
                " (test mode)" if MOCK else f" ({'LDAPS' if d['security'] == 'ldaps' else 'StartTLS'})")})
            r["steps"].append({"ok": True, "what": "Signed in as the service account"})
            try:
                base = base_of(c, d)
            except Problem as e:
                r["steps"].append({"ok": False, "what": str(e)})
                continue
            r["base"] = base
            c.search(base, GROUP_CLASSES, attributes=["cn"], size_limit=1000)
            n = len([e for e in c.response or [] if e.get("dn")])
            r["steps"].append({"ok": n > 0, "what": f"Base {base}: {n}{'+' if n >= 1000 else ''} groups found" if n
                               else f"Base {base}: no groups found (wrong base DN, or the account may not read them)"})
            r["ok"] = n > 0
        finally:
            c.unbind()
    audit(user, "settings", what="directory test", ok=all(x["ok"] for x in out))
    return {"servers": out, "ok": all(x["ok"] for x in out)}


@router.get("/groups")
def search_groups(q: str = "", user: str = Depends(current_user)):
    """Group names for the Policy page (AD groups), matching q."""
    q = q.strip()[:64]
    if len(q) < 2:
        return {"groups": []}
    try:
        c, base = service()
    except Problem as e:
        return {"groups": [], "problem": str(e)}
    try:
        c.search(base, f"(&{GROUP_CLASSES}(cn=*{escape_filter_chars(q)}*))", attributes=["cn"], size_limit=30)
        names = sorted({_first(e, "cn") for e in c.response or [] if e.get("dn")} - {""}, key=str.lower)
    finally:
        c.unbind()
    return {"groups": names}


class Who(BaseModel):
    name: str = Field(min_length=1, max_length=128)


@router.post("/lookup")
def lookup(body: Who, user: str = Depends(current_user)):
    """A person's groups and which role directory sign-in would give them (a check for the administrator)."""
    d = load()
    try:
        c, base = service(d)
    except Problem as e:
        raise HTTPException(409, str(e))
    try:
        u = find_user(c, base, d, body.name)
        if not u:
            raise HTTPException(404, f"No one called {body.name} in the directory.")
        dns: set = set()
        gs = groups_of(c, base, u["dn"], u["uid"], dns)
    finally:
        c.unbind()
    role = role_for(d, {g.lower() for g in gs}, dns)
    dom = domain_of(base) or "directory"
    return {"user": u["name"], "uid": u["uid"], "dn": u["dn"], "groups": gs, "role": role if d["signin"] else None,
            "signs_in_as": f"{u['uid']}@{dom}".lower()}
