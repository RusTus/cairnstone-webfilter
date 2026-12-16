#!/usr/bin/env python3
"""Block page: what people see when they open a blocked site.

Blocked names resolve to this box, so the browser comes here with the blocked site in its Host header. The
page asks the DNS filter (over its local socket) why that site is blocked for this computer, and says so.
Serves HTTP (port 80) and HTTPS (with the box's own self-signed certificate - browsers warn for HTTPS sites).
The filter (wsa-dns) answers the box's port 443 itself: devices in groups with HTTPS inspection get the page inside
a certificate for the site's own name from the inspection CA (relayed here as plain HTTP, like the proxy); all
others are passed on, unopened, to this service's HTTPS on WSA_HTTPS_HOST:WSA_HTTPS_PORT (127.0.0.1:8444), each
connection preceded by a PROXY protocol line naming the device (only trusted there).

Warn mode: the page warns instead, with a Continue button; continuing is logged by the filter and opens the
site for that device for a while.

Access requests (on unless turned off in the web interface): the blocked page has a short form to ask for the
site. A request is written as one small file into REQUESTS_DIR, which the web interface picks up. Not offered for
security categories. Limited per device (MAX_REQUESTS an hour, one per site).

Branding (Branding page of the web interface): the organisation's name and logo on every page, and the texts of
the block and warning pages, with placeholders. Read from BRANDING / LOGO again whenever they change.

Proxy mode: blocked plain-HTTP requests through the proxy (wsa-dns) are relayed here with the client's address in
X-WSA-Client, trusted only from this box itself. /wpad.dat and /proxy.pac serve the proxy's browser setup file
(for WPAD: a DNS name "wpad" pointing here), with %ADDR% as the address the browser reached us on.

Standard library only.
"""

import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DNS_SOCKET = os.environ.get("WSA_DNS_SOCKET", "/run/wsa/dns.sock")
THEME = os.environ.get("WSA_THEME", "dark")  # dark | light | auto
CERT = os.environ.get("WSA_CERT", "/etc/wsa/blockpage.pem")
REQUESTS_DIR = os.environ.get("WSA_REQUESTS_DIR", "/var/lib/wsa-requests")
REQUESTS_CONF = os.environ.get("WSA_REQUESTS_CONF", "/etc/wsa/requests.json")
NO_REQUEST = {"malware", "phishing", "cryptojacking", "threats"}
BRANDING = os.environ.get("WSA_BRANDING", "/etc/wsa/branding.json")
LOGO = os.environ.get("WSA_BRANDING_LOGO", "/etc/wsa/branding-logo")
LANGUAGE = os.environ.get("WSA_LANGUAGE", "/etc/wsa/language.json")  # Settings, Language (written by the web UI)
STAFF = os.path.join(REQUESTS_DIR, "staff-status.data")  # written by the web interface: what "My status" shows
PAC = os.environ.get("WSA_PROXY_PAC", "/etc/wsa/proxy.pac")  # Settings, Proxy: browser setup file (WPAD)
# the HTTPS inspection CA's revocation list (signed each day by the filter), named in each site certificate it makes
CRL = os.environ.get("WSA_INSPECT_CRL", "/var/lib/wsa/inspect.crl")
_here = os.path.dirname(os.path.abspath(__file__))
TEXTS = os.environ.get("WSA_BLOCKPAGE_TEXTS") or next(
    (p for p in (os.path.join(_here, "blockpage-texts.json"), os.path.join(_here, "texts.json")) if os.path.exists(p)),
    os.path.join(_here, "blockpage-texts.json"))
MAX_REQUESTS = 5
MAX_REQUESTS_ALL = 300  # from everyone, an hour
_asked: dict = {}  # device -> [(time, site)]
_asked_lock = threading.Lock()
# signs the Continue button, so only a warning page this box showed can open a site (not a link from elsewhere)
SECRET = os.urandom(32)

# ---- languages (texts.json; Settings, Language picks one or follows the visitor's browser) ----
def _load_texts() -> dict:
    try:
        with open(TEXTS, encoding="utf-8") as f:
            d = json.load(f)
        return {k: v for k, v in d.items() if not k.startswith("_") and isinstance(v, dict)}
    except (OSError, ValueError):
        return {}


TEXT = _load_texts()
EN = TEXT.get("en", {})
LABELS = dict(EN.get("cats", {}))  # (English names, for anything that still wants them)
_lang: dict = {"key": None, "data": {}}


def language() -> dict:
    """{people: en|es|...|auto, fallback, region, clock}: re-read only after a change."""
    key = _mtime(LANGUAGE)
    with _brand_lock:
        if key != _lang["key"]:
            d = {"people": "auto", "fallback": "en", "region": "", "clock": ""}  # (auto: each visitor's browser)
            try:
                with open(LANGUAGE) as f:
                    got = json.load(f)
                if isinstance(got, dict):
                    d.update({k: str(got[k]) for k in d if isinstance(got.get(k), str)})
            except (OSError, ValueError):
                pass
            _lang.update(key=key, data=d)
        return dict(_lang["data"])


def pick_language(accept: str = "") -> str:
    """The language for one visitor: the setting, or (auto) the first of their browser's languages we have."""
    d = language()
    if d["people"] != "auto":
        return d["people"] if d["people"] in TEXT else "en"
    prefs = []
    for i, part in enumerate((accept or "")[:500].split(",")):
        bits = part.strip().split(";")
        q = 1.0
        for x in bits[1:]:
            if x.strip().startswith("q="):
                try:
                    q = float(x.strip()[2:])
                except ValueError:
                    q = 0
        code = bits[0].strip().lower().split("-")[0]
        if code and q > 0:
            prefs.append((-q, i, code))
    for _, _, code in sorted(prefs):
        if code in TEXT:
            return code
    return d["fallback"] if d["fallback"] in TEXT else "en"


def T(lang: str) -> dict:
    t = dict(EN)
    t.update(TEXT.get(lang, {}))
    t["cats"] = {**EN.get("cats", {}), **TEXT.get(lang, {}).get("cats", {})}
    return t


def label_of(cat: str | None, t: dict) -> str:
    if cat == "limit:all":   # a time or data limit used up for today (policy group limits)
        return t["limit_all"]
    if cat and cat.startswith("limit:"):
        return t["limit"].replace("{category}", label_of(cat[6:], t))
    return t["cats"].get(cat or "", (cat or "").replace("_", " ").capitalize() or t["filtered"])


def when_text(at: float | None = None) -> str:
    """The time on the block page, in the box's date and clock format (Settings, Language)."""
    d = language()
    h12 = d["clock"] == "12" or (d["clock"] != "24" and d["region"] in ("en-US", "en-CA", "en-AU", "en-NZ", "en-IN", "en-PH"))
    date = {"en-US": "%m/%d/%Y", "en-GB": "%d/%m/%Y", "en-IE": "%d/%m/%Y", "en-AU": "%d/%m/%Y", "en-NZ": "%d/%m/%Y",
            "en-ZA": "%Y/%m/%d", "en-IN": "%d/%m/%Y", "en-CA": "%Y-%m-%d"}.get(d["region"], "%Y-%m-%d")
    return time.strftime(date + (" %I:%M %p" if h12 else " %H:%M"), time.localtime(at))


def texts(b: dict, t: dict) -> dict:
    """The block and warning texts: Branding's own when set, else this language's."""
    return {k: (b[k] if b.get(k) and b[k] != DEFAULTS[k] else t[k]) for k in ("block_title", "block_text", "warn_title", "warn_text")}



# ---- branding ----
DEFAULTS = {
    "name": "",          # the organisation, shown at the top of each page
    "contact": "",       # how to reach the IT team, e.g. "the IT office, room 12, extension 214"
    "theme": "",         # dark | light | auto (empty: the box's default)
    "block_title": "This site is blocked",
    "block_text": "This network filters websites.",
    "warn_title": "This site may not be appropriate here",
    "warn_text": ("This network's policy discourages this kind of site. You can still continue: your visit will be "
                  "recorded and may be reviewed by your administrator."),
}
PLACEHOLDERS = ("site", "category", "policy", "device", "organisation", "contact")
LOGO_TYPES = {b"\x89PNG\r\n\x1a\n": "image/png", b"\xff\xd8\xff": "image/jpeg", b"GIF87a": "image/gif",
              b"GIF89a": "image/gif"}
_brand: dict = {"key": None, "data": dict(DEFAULTS), "logo": None}
_brand_lock = threading.Lock()


def logo_type(data: bytes) -> str | None:
    for magic, mime in LOGO_TYPES.items():
        if data.startswith(magic):
            return mime
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _mtime(path: str) -> float:
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return 0


def brand() -> dict:
    """The branding settings, with defaults for anything left empty. Cheap to call: re-read only after a change."""
    key = (_mtime(BRANDING), _mtime(LOGO))
    with _brand_lock:
        if key != _brand["key"]:
            d = dict(DEFAULTS)
            try:
                with open(BRANDING) as f:
                    got = json.load(f)
                if isinstance(got, dict):
                    d.update({k: str(v) for k, v in got.items() if k in DEFAULTS and isinstance(v, str) and v.strip()})
            except (OSError, ValueError):
                pass
            try:
                with open(LOGO, "rb") as f:
                    data = f.read(1 << 20)
                logo = (data, logo_type(data)) if logo_type(data) else None
            except OSError:
                logo = None
            _brand.update(key=key, data=d, logo=logo)
        return dict(_brand["data"], has_logo=_brand["logo"] is not None)


def logo() -> tuple[bytes, str] | None:
    brand()
    return _brand["logo"]


def fill(template: str, values: dict) -> str:
    """Puts the values in for {site}, {category}... (unknown names stay as they are). Returns HTML: the text is
    escaped, blank lines start a new paragraph and single line breaks stay."""
    text = re.sub(r"\{(\w+)\}", lambda m: str(values.get(m.group(1), m.group(0))), template)
    paras = [p.strip() for p in re.split(r"\n\s*\n", text.strip()) if p.strip()]
    return "".join(f"<p>{html.escape(p).replace(chr(10), '<br>')}</p>" for p in paras)


def org_bar(b: dict, logo_url: str) -> str:
    if not b["name"] and not b["has_logo"]:
        return ""
    img = f'<img src="{html.escape(logo_url)}" alt="">' if b["has_logo"] else ""
    return f'<div class="org">{img}<span>{html.escape(b["name"])}</span></div>'


def ask(cmd: str, client_ip: str, name: str) -> dict:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            s.connect(DNS_SOCKET)
            s.sendall(f"{cmd} {client_ip} {name}\n".encode())
            return json.loads(s.makefile().readline() or "{}")
    except (OSError, ValueError):
        return {}


def why(client_ip: str, name: str) -> dict:
    return ask("why", client_ip, name)


def sign(client_ip: str, site: str, t: int) -> str:
    return hmac.new(SECRET, f"{client_ip}|{site}|{t}".encode(), hashlib.sha256).hexdigest()


def token_ok(client_ip: str, site: str, t: str, mac: str) -> bool:
    try:
        age = time.time() - int(t)
    except ValueError:
        return False
    return 0 <= age < 3600 and hmac.compare_digest(sign(client_ip, site, int(t)), mac)


PALETTES = """
:root{--bg:#12171d;--card:#1b222b;--line:#2c3540;--ink:#e6e9ee;--muted:#9aa5b1;--red:#ff7a68;
--amber:#f7b545;--warn-ink:#f7b545;
--bad-ink:#ff8a7a;--blue:#5b97cc;--green:#3cc98d;--ok-ink:#3cc98d;--shadow:0 1px 3px rgba(0,0,0,.35);--tint:18%;color-scheme:dark}
"""
LIGHT = """--bg:#f4f6f9;--card:#ffffff;--line:#e6e9ee;--ink:#1f2933;--muted:#6b7785;--red:#ff6854;
--amber:#f0a020;--warn-ink:#a86b00;
--bad-ink:#c62f2b;--blue:#447fb3;--green:#2db87d;--ok-ink:#1e8a4c;--shadow:0 1px 3px rgba(20,30,40,.08);--tint:13%;color-scheme:light"""


def css(theme: str) -> str:
    out = PALETTES
    if theme == "light":
        out += ":root{" + LIGHT + "}"
    elif theme == "auto":
        out += "@media (prefers-color-scheme: light){:root{" + LIGHT + "}}"
    return out + """
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;
background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.card{width:100%;max-width:560px;background:var(--card);border-radius:6px;box-shadow:var(--shadow);
border-top:4px solid var(--accent);overflow:hidden}
.head{display:flex;gap:14px;align-items:center;padding:22px 24px;border-bottom:1px solid var(--line)}
.icon{flex:none;width:44px;height:44px;border-radius:50%;display:grid;place-items:center;
background:color-mix(in srgb,var(--accent) var(--tint),var(--card));color:var(--accent-ink)}
.card{--accent:var(--red);--accent-ink:var(--bad-ink)}.card.info{--accent:var(--blue);--accent-ink:var(--blue)}
h1{margin:0;font-size:14px;font-weight:700;text-transform:uppercase;letter-spacing:.4px}
.site{margin:2px 0 0;font-size:20px;font-weight:600;word-break:break-all}
.body{padding:20px 24px}
dl{display:grid;grid-template-columns:auto 1fr;gap:8px 18px;margin:0 0 18px}
dt{color:var(--muted)}.muted{color:var(--muted)}dd{margin:0;word-break:break-all}
.cat{display:inline-block;padding:1px 10px;border-radius:999px;font-weight:600;color:var(--bad-ink);
background:color-mix(in srgb,var(--red) var(--tint),var(--card))}
p{margin:0;color:var(--muted)}p+p{margin-top:10px}
.org{display:flex;align-items:center;gap:12px;padding:14px 24px;border-bottom:1px solid var(--line);font-weight:600}
.org img{max-height:44px;max-width:180px;object-fit:contain}
.text{margin-bottom:12px}
.card.warn{--accent:var(--amber);--accent-ink:var(--warn-ink)}
.card.warn .cat{color:var(--warn-ink);background:color-mix(in srgb,var(--amber) var(--tint),var(--card))}
form{margin-top:20px;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
button{font:inherit;font-weight:600;border:0;border-radius:4px;padding:9px 18px;cursor:pointer;
background:var(--amber);color:#1b1300}
button:hover{filter:brightness(1.08)}
.note{font-size:13px}
form.ask{display:grid;gap:12px;align-items:stretch;margin-top:14px}
.admin{margin-top:16px;font-size:13px}.admin a{color:var(--muted)}
form.ask label{display:grid;gap:4px;color:var(--muted);font-size:13px}
form.ask input,form.ask textarea{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);
border-radius:4px;padding:8px 10px;width:100%}
form.ask textarea{resize:vertical}
form.ask button{justify-self:start;background:var(--blue);color:#fff}
.me{margin-top:14px;font-size:13px}.me a{color:var(--blue)}
.pills{display:flex;flex-wrap:wrap;gap:6px}
.cat.w{color:var(--warn-ink);background:color-mix(in srgb,var(--amber) var(--tint),var(--card))}
.cat.ok{color:var(--ok-ink);background:color-mix(in srgb,var(--green) var(--tint),var(--card))}
dd ul{margin:0;padding-left:18px}
h2{margin:6px 0 10px;font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:.4px;color:var(--muted)}
.reqs{list-style:none;margin:0 0 14px;padding:0;border-top:1px solid var(--line)}
.reqs li{display:flex;gap:12px;align-items:center;flex-wrap:wrap;padding:8px 0;border-bottom:1px solid var(--line)}
.site-s{font-weight:600;overflow-wrap:anywhere;flex:1 1 12em}.muted-s{color:var(--muted);font-size:13px}
"""


SHIELD_OK = (
    '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7'
    'c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>'
)

SHIELD = (
    '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7'
    'c0 6 8 10 8 10z"/><path d="m9.5 9.5 5 5"/><path d="m14.5 9.5-5 5"/></svg>'
)


def requests_on() -> bool:
    try:
        with open(REQUESTS_CONF) as f:
            return bool(json.load(f).get("enabled", True))
    except (OSError, ValueError, AttributeError):
        return True


def admin_url() -> str:
    """How admins reach the web interface (written there at an admin's sign-in), or ""."""
    try:
        with open(REQUESTS_CONF) as f:
            u = json.load(f).get("admin_url") or ""
    except (OSError, ValueError, AttributeError):
        return ""
    return u if isinstance(u, str) and re.fullmatch(r"https://[A-Za-z0-9.:\[\]-]{1,260}", u) else ""


def signin_url() -> str:
    """Where the sign-in page is (written by the web interface when it is turned on), else the admins' address."""
    try:
        with open(REQUESTS_CONF) as f:
            u = json.load(f).get("signin_url") or ""
    except (OSError, ValueError, AttributeError):
        u = ""
    return u if isinstance(u, str) and re.fullmatch(r"https://[A-Za-z0-9.:\[\]-]{1,260}", u) else admin_url()


def admin_link(site: str, info: dict, t: dict) -> str:
    """'Administrator: allow this site': opens the web interface on a confirm box (an admin signs in there first).
    Not for security categories or bare addresses."""
    u = admin_url()
    if not u or info.get("category") in NO_REQUEST or is_ip(site) or site == "this site":
        return ""
    q = urllib.parse.urlencode({"site": site, "group": info.get("group") or "", "category": info.get("category") or ""})
    return f'<p class="admin"><a href="{html.escape(u + "/#/allow?" + q)}" rel="noopener">{html.escape(t["admin_allow"])}</a></p>'


def signin_link(client_ip: str, t: dict, data: dict | None = None) -> str:
    """The sign-in page (Settings, Directory, Sign-in page) for a device with nobody signed in: a phone or a personal
    laptop gets its person's access there. On the web interface's address (where passwords are typed over HTTPS)."""
    data = staff_data() if data is None else data
    u = signin_url()
    if not u or not data.get("signin") or client_ip in set(data.get("named") or []):
        return ""
    return f'<p class="admin"><a href="{html.escape(u + "/signin")}" rel="noopener">{html.escape(t["signin_link"])}</a></p>'


def always_declined(site: str) -> bool:
    """A site whose requests are declined at once (Requests page, Always decline): no form for it."""
    try:
        with open(REQUESTS_CONF) as f:
            x = json.load(f).get("auto_decline") or []
    except (OSError, ValueError, AttributeError):
        return False
    return isinstance(x, list) and site.lower().rstrip(".") in x


def request_form(site: str, client_ip: str, info: dict, t: dict | None = None) -> str:
    if not requests_on() or info.get("category") in NO_REQUEST or is_ip(site) or site == "this site" or always_declined(site):
        return ""
    tx = t or T("en")
    t = int(time.time())
    e = html.escape
    return f"""<form class="ask" method="post" action="/__request">
<input type="hidden" name="site" value="{e(site)}"><input type="hidden" name="t" value="{t}">
<input type="hidden" name="mac" value="{sign(client_ip, "request|" + site, t)}">
<label>{e(tx["your_name"])}<input name="who" maxlength="80" autocomplete="name"></label>
<label>{e(tx["why_need"])}<textarea name="why" maxlength="500" rows="3" required></textarea></label>
<button type="submit">{e(tx["ask_button"])}</button></form>"""


def values(site: str, client_ip: str, info: dict, label: str, b: dict, t: dict | None = None) -> dict:
    t = t or T("en")
    return {"site": site, "category": label, "policy": info.get("group") or "-", "device": client_ip,
            "organisation": b["name"] or t["this_org"], "contact": b["contact"] or t["your_admin"]}


def page(site: str, client_ip: str, info: dict, theme: str, logo_url: str = "/__logo", form: bool = True,
         b: dict | None = None, lang: str = "") -> str:
    lang = lang or pick_language()
    t = T(lang)
    label = label_of(info.get("category"), t)
    e = html.escape
    b = b or brand()
    x = texts(b, t)
    v = values(site, client_ip, info, label, b, t)
    file = info.get("file")
    virus = info.get("virus")
    title = fill_line(t["virus_title"] if virus else t["dl_title"] if file else x["block_title"], v)
    text = e(t["virus_text"]) if virus else e(t["dl_text"]) if file else fill(x["block_text"], v)
    file_row = f'<dt>{e(t["file"])}</dt><dd class="file">{e(file)}</dd>\n' if file else ""
    if virus:
        file_row += f'<dt>{e(t["virus"])}</dt><dd class="file">{e(virus)}</dd>\n'
    # what matched: the entry on the list that blocked it ("casino.example" on the gambling list)
    ent = info.get("entry")
    matched = f'<dt>{e(t["matched"])}</dt><dd class="file">{e(ent)}</dd>\n' if isinstance(ent, str) and ent and not file else ""
    # sent here by another site (pokerstars.com redirects to fanduel.com): say so, or the allow they got looks broken
    frm = info.get("from")
    if isinstance(frm, str) and frm and not file:
        matched += (f'<dt>{e(t["came_from"])}</dt><dd><span class="file">{e(frm)}</span> '
                    f'<span class="muted">{e(t["came_from_note"])}</span></dd>\n')
    return f"""<!doctype html><html lang="{e(lang)}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>{e(t["page_blocked"])}</title><style>{css(theme)}</style></head><body>
<main class="card">{org_bar(b, logo_url)}<div class="head"><div class="icon">{SHIELD}</div><div>
<h1>{e(title)}</h1><div class="site">{e(site)}</div></div></div>
<div class="body"><dl>
{file_row}<dt>{e(t["category"])}</dt><dd><span class="cat">{e(label)}</span></dd>
{matched}
<dt>{e(t["policy"])}</dt><dd>{e(info.get("group") or "-")}</dd>
<dt>{e(t["device"])}</dt><dd>{e(client_ip)}</dd>
<dt>{e(t["time"])}</dt><dd>{e(when_text())}</dd>
</dl><div class="text">{text}</div>{ask_text(site, client_ip, info, b, form, t)}{admin_link(site, info, t) if form else ""}
{signin_link(client_ip, t)}<p class="me"><a href="/__me">{e(t["me_link"])}</a></p></div></main></body></html>"""


def fill_line(template: str, v: dict) -> str:
    return " ".join(re.sub(r"\{(\w+)\}", lambda m: str(v.get(m.group(1), m.group(0))), template).split())


def ask_text(site: str, client_ip: str, info: dict, b: dict, form: bool = True, t: dict | None = None) -> str:
    t = t or T("en")
    f = request_form(site, client_ip, info, t) if form else ""
    if f:
        return f"<p>{html.escape(t['ask_intro'])}</p>" + f
    return f"<p>{html.escape(fill_line(t['ask_contact'], {'contact': b['contact'] or t['your_admin']}))}</p>"


def message_page(title: str, site: str, text: str, theme: str, ok: bool, lang: str = "en") -> str:
    e = html.escape
    return f"""<!doctype html><html lang="{e(lang)}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>{e(title)}</title><style>{css(theme)}</style></head><body>
<main class="card{' info' if ok else ''}">{org_bar(brand(), "/__logo")}<div class="head"><div class="icon">{SHIELD_OK if ok else SHIELD}</div><div>
<h1>{e(title)}</h1><div class="site">{e(site)}</div></div></div>
<div class="body"><p>{e(text)}</p></div></main></body></html>"""


WARN_ICON = (
    '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0'
    'l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>'
)


def warn_page(site: str, path: str, client_ip: str, info: dict, theme: str, logo_url: str = "/__logo",
              b: dict | None = None, lang: str = "") -> str:
    """Warn mode: the site is not for work, but people may continue (and that is logged)."""
    lang = lang or pick_language()
    tx = T(lang)
    label = label_of(info.get("category"), tx)
    minutes = int(info.get("minutes") or 60)
    t = int(time.time())
    e = html.escape
    b = b or brand()
    x = texts(b, tx)
    v = values(site, client_ip, info, label, b, tx)
    return f"""<!doctype html><html lang="{e(lang)}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>{e(tx["page_sure"])}</title><style>{css(theme)}</style></head><body>
<main class="card warn">{org_bar(b, logo_url)}<div class="head"><div class="icon">{WARN_ICON}</div><div>
<h1>{e(fill_line(x["warn_title"], v))}</h1><div class="site">{e(site)}</div></div></div>
<div class="body"><dl>
<dt>{e(tx["category"])}</dt><dd><span class="cat">{e(label)}</span></dd>
<dt>{e(tx["policy"])}</dt><dd>{e(info.get("group") or "-")}</dd>
<dt>{e(tx["device"])}</dt><dd>{e(client_ip)}</dd>
</dl>{fill(x["warn_text"], v)}
<form method="post" action="/__continue"><input type="hidden" name="site" value="{e(site)}">
<input type="hidden" name="path" value="{e(path)}"><input type="hidden" name="t" value="{t}">
<input type="hidden" name="mac" value="{sign(client_ip, site, t)}">
<button type="submit">{e(tx["continue"])}</button>
<span class="note">{e(fill_line(tx["opens_for"], {"minutes": minutes}))}</span></form></div></main></body></html>"""


def going_page(site: str, url: str, theme: str, lang: str = "en") -> str:
    e = html.escape
    t = T(lang)
    return f"""<!doctype html><html lang="{e(lang)}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<meta http-equiv="refresh" content="6;url={e(url)}">
<title>{e(fill_line(t["opening_title"], {"site": site}))}</title><style>{css(theme)}</style></head><body>
<main class="card info"><div class="head"><div class="icon">{SHIELD_OK}</div><div>
<h1>{e(t["opening"])}</h1><div class="site">{e(site)}</div></div></div>
<div class="body"><p>{e(t["opening_text"])} <a href="{e(url)}">{e(t["try_again"])}</a>.</p>
</div></main></body></html>"""


def info_page(site: str, client_ip: str, info: dict, theme: str, own: bool, lang: str = "en") -> str:
    """Not blocked: either someone opened the filter's own address, or the name is no longer blocked
    (the browser or device still had the old DNS answer cached)."""
    e = html.escape
    t = T(lang)
    title, text = (t["filter"], t["filter_text"]) if own else (t["not_blocked"], t["not_blocked_text"])
    return f"""<!doctype html><html lang="{e(lang)}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>{e(title)}</title><style>{css(theme)}</style></head><body>
<main class="card info">{org_bar(brand(), "/__logo")}<div class="head"><div class="icon">{SHIELD_OK}</div><div>
<h1>{e(title)}</h1><div class="site">{e(site)}</div></div></div>
<div class="body"><dl>
<dt>{e(t["policy"])}</dt><dd>{e(info.get("group") or "-")}</dd>
<dt>{e(t["device"])}</dt><dd>{e(client_ip)}</dd>
</dl><p>{e(text)}</p></div></main></body></html>"""


def staff_data() -> dict:
    try:
        with open(STAFF) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def my_requests(client_ip: str, data: dict) -> list[dict]:
    """This device's requests: answered ones from the web interface, and ones it has not picked up yet."""
    out = [r for r in (data.get("requests") or {}).get(client_ip, []) if isinstance(r, dict)]
    try:
        names = [n for n in os.listdir(REQUESTS_DIR) if n.endswith(".json") and not n.startswith(".")][-500:]
    except OSError:
        names = []
    for n in names:
        try:
            with open(os.path.join(REQUESTS_DIR, n)) as f:
                r = json.load(f)
        except (OSError, ValueError):
            continue
        if isinstance(r, dict) and r.get("client") == client_ip and not any(
                x.get("site") == r.get("site") and x.get("status") == "pending" for x in out):
            out.append({"site": r.get("site"), "t": r.get("t"), "status": "pending"})
    return sorted(out, key=lambda r: -(r.get("t") or 0))[:20]


def status_page(client_ip: str, info: dict, theme: str, lang: str = "en") -> str:
    """My status: the device's policy group, what is blocked or warned for it, its limits and its requests."""
    e = html.escape
    t = T(lang)
    data = staff_data()
    name = info.get("group") or ""
    g = (data.get("groups") or {}).get(name) or {}
    pill = lambda c, cls="cat": f'<span class="{cls}">{e(label_of(c, t))}</span>'  # noqa: E731
    rows = [f'<dt>{e(t["policy"])}</dt><dd>{e(name or "-")}</dd>', f'<dt>{e(t["device"])}</dt><dd>{e(client_ip)}</dd>']
    if g.get("allow_only"):
        rows.append(f'<dt>{e(t["me_blocked"])}</dt><dd>{e(t["me_allow_only"])}</dd>')
    elif g.get("block"):
        rows.append(f'<dt>{e(t["me_blocked"])}</dt><dd class="pills">{"".join(pill(c) for c in g["block"])}</dd>')
    if g.get("warn"):
        rows.append(f'<dt>{e(t["me_warned"])}</dt><dd class="pills">{"".join(pill(c, "cat w") for c in g["warn"])}</dd>')
    lim = []
    for x in g.get("limits") or []:
        what = ", ".join(label_of(c, t) for c in x.get("categories") or []) or t["me_everything"]
        amount = " + ".join(fill_line(t[k], {"n": x[n]}) for n, k in (("minutes", "me_minutes"), ("mb", "me_mb")) if x.get(n))
        lim.append(f"<li>{e(what)}: {e(amount)}</li>")
    if lim:
        rows.append(f'<dt>{e(t["me_limits"])}</dt><dd><ul>{"".join(lim)}</ul></dd>')
    if g.get("safe_search"):
        rows.append(f'<dt>{e(t["me_search"])}</dt><dd>{e(t["me_safe_search"])}</dd>')
    reqs = my_requests(client_ip, data)
    state = {"pending": t["me_pending"], "allowed": t["me_allowed"], "declined": t["me_declined"]}
    items = []
    for r in reqs:
        st = state.get(r.get("status"), "")
        if r.get("status") == "allowed" and r.get("until"):
            st = fill_line(t["me_allowed_until"], {"time": when_text(r["until"])}) if r["until"] > time.time() else t["me_ended"]
        cls = {"pending": "w", "declined": "", "allowed": "ok"}.get(r.get("status"), "")
        items.append(f'<li><span class="site-s">{e(str(r.get("site") or ""))}</span><span class="muted-s">'
                     f'{e(when_text(r.get("t")))}</span><span class="cat {cls}">{e(st)}</span></li>')
    req_html = f'<ul class="reqs">{"".join(items)}</ul>' if items else f'<p>{e(t["me_no_requests"])}</p>'
    return f"""<!doctype html><html lang="{e(lang)}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>{e(t["me_title"])}</title><style>{css(theme)}</style></head><body>
<main class="card info">{org_bar(brand(), "/__logo")}<div class="head"><div class="icon">{SHIELD_OK}</div><div>
<h1>{e(t["filter"])}</h1><div class="site">{e(t["me_title"])}</div></div></div>
<div class="body"><dl>{"".join(rows)}</dl>
<h2>{e(t["me_requests"])}</h2>{req_html}<p class="note">{e(t["me_note"])}</p>{signin_link(client_ip, t, data)}</div></main></body></html>"""


def client_of(peer: str, forwarded: str | None) -> str:
    """Who is asking: the connection's address, or (from the proxy on this box only) X-WSA-Client."""
    peer = peer.removeprefix("::ffff:")
    if forwarded and peer in ("127.0.0.1", "::1"):
        try:
            ip = ipaddress.ip_address(forwarded.strip())
            return str(getattr(ip, "ipv4_mapped", None) or ip)
        except ValueError:
            pass
    return peer


DL_CATEGORIES = {"dl:programs", "dl:scripts", "dl:disk_images", "dl:encrypted", "virus"}


def download_of(peer: str, header: str | None) -> dict | None:
    """A download the filter blocked (X-WSA-Download from the proxy on this box only): its category and file, and
    for a file with a virus the virus scanner's name for it."""
    if not header or peer.removeprefix("::ffff:") not in ("127.0.0.1", "::1"):
        return None
    parts = dict(p.strip().split("=", 1) for p in header.split(";") if "=" in p)
    cat = parts.get("category", "")
    if cat not in DL_CATEGORIES:
        return None
    file = " ".join(urllib.parse.unquote(parts.get("file", "")).split())[:200]
    out = {"category": cat, "file": file or "-"}
    if cat == "virus":
        out["virus"] = " ".join(urllib.parse.unquote(parts.get("virus", "")).split())[:120] or "-"
    return out


# The "am I online?" checks of phones, tablets and computers (the filter's policy::CAPTIVE_PROBES). On a sign-in
# network (a group with Ask devices to sign in) they come here: a device nobody is signed in on is sent to the sign-in
# page (the phone opens its sign-in sheet), any other gets the answer the check's own server gives.
APPLE_OK = b"<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"
PROBES = {
    "captive.apple.com": "apple", "www.appleiphonecell.com": "apple", "www.itools.info": "apple",
    "www.ibook.info": "apple", "www.airport.us": "apple", "www.thinkdifferent.us": "apple",
    "connectivitycheck.gstatic.com": "204", "connectivitycheck.android.com": "204", "clients3.google.com": "204",
    "www.msftconnecttest.com": "msft", "ipv6.msftconnecttest.com": "msft", "www.msftncsi.com": "ncsi",
    "detectportal.firefox.com": "firefox", "nmcheck.gnome.org": "gnome", "connectivity-check.ubuntu.com": "ubuntu",
}


def probe_answer(kind: str, path: str) -> tuple[int, dict, bytes]:
    """What the check's own server answers when the network is open: (status, headers, body)."""
    if kind == "apple":
        return 200, {"Content-Type": "text/html"}, APPLE_OK
    if kind == "msft":
        if path.startswith("/redirect"):   # (Windows opens this in the browser: say it is done)
            return 200, {"Content-Type": "text/plain"}, b"You are online. You can close this window."
        return 200, {"Content-Type": "text/plain"}, b"Microsoft Connect Test"
    if kind == "ncsi":
        return 200, {"Content-Type": "text/plain"}, b"Microsoft NCSI"
    if kind == "firefox":
        return 200, {"Content-Type": "text/plain"}, b"success\n"
    if kind == "gnome":
        return 200, {"Content-Type": "text/plain", "X-NetworkManager-Status": "online"}, b"NetworkManager is online\n"
    if kind == "ubuntu":
        return 204, {"X-NetworkManager-Status": "online"}, b""
    return 204, {}, b""


def captive_target(client_ip: str, data: dict | None = None) -> str:
    """Where a device's online check is sent: the sign-in page when it is on and nobody is signed in on the device,
    else "" (answer as the open internet would)."""
    data = staff_data() if data is None else data
    u = signin_url()
    if not u or not data.get("signin") or client_ip in set(data.get("named") or []):
        return ""
    return u + "/signin"


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


class Handler(BaseHTTPRequestHandler):
    server_version = "blockpage"
    sys_version = ""
    timeout = 15  # (a client that stops sending gives up its thread)

    def end_headers(self):
        # no other site may show these pages in a frame (and trick a click on Continue)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
        super().end_headers()

    def do_GET(self):
        host = (self.headers.get("Host") or "").strip().lower()[:253]
        site = host if host.startswith("[") else host.split(":")[0]
        site = site or "this site"
        client = client_of(self.client_address[0], self.headers.get("X-WSA-Client"))
        if self.path.split("?")[0] == "/__logo" and self.command in ("GET", "HEAD"):
            return self.send_logo()
        if self.path.split("?")[0] == "/__inspect.crl" and self.command in ("GET", "HEAD"):
            return self.send_crl()
        if self.path.split("?")[0] in ("/wpad.dat", "/proxy.pac") and self.command in ("GET", "HEAD") and self.send_pac():
            return
        if site.rstrip(".") in PROBES and self.command in ("GET", "HEAD"):
            return self.send_probe(PROBES[site.rstrip(".")], client)
        theme = brand()["theme"] or THEME
        if "theme=light" in self.path:
            theme = "light"
        elif "theme=dark" in self.path:
            theme = "dark"
        info = why(client, site)
        lang = self.lang()
        own = is_ip(site) or site == "this site"
        path = self.path if self.path.startswith("/") and len(self.path) <= 1024 else "/"
        if self.command == "POST" and self.path == "/__continue":
            return self.do_continue(client, theme)
        if self.command == "POST" and self.path == "/__request":
            return self.do_request(client, theme)
        dl = download_of(self.client_address[0], self.headers.get("X-WSA-Download"))
        if path.split("?")[0] == "/__me" or (own and path.split("?")[0] == "/"):
            status, text = 200, status_page(client, info, theme, lang)
        elif dl:
            # (the site itself is allowed, so a request form there would reach the site: the page says whom to ask)
            status, text = 403, page(site, client, {**info, **dl, "blocked": True}, theme, form=False, lang=lang)
        # no answer from the filter: a name that led here was blocked, so say so
        elif info.get("warn"):
            status, text = 403, warn_page(site, path, client, info, theme, lang=lang)
        elif info.get("blocked") or (not info and not own):
            status, text = 403, page(site, client, info, theme, lang=lang)
        else:
            status, text = 200, info_page(site, client, info, theme, own, lang)
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_HEAD = do_GET

    def send_probe(self, kind: str, client: str):
        target = captive_target(client)
        if target:
            body = f'<!doctype html><title>Sign in</title><a href="{html.escape(target)}">Sign in</a>'.encode()
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        else:
            status, headers, body = probe_answer(kind, self.path)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(body)

    def send_pac(self) -> bool:
        try:
            with open(PAC) as f:
                text = f.read()
        except OSError:
            return False
        addr = self.connection.getsockname()[0].removeprefix("::ffff:")
        body = text.replace("%ADDR%", f"[{addr}]" if ":" in addr else addr).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ns-proxy-autoconfig")
        self.send_header("Cache-Control", "max-age=300")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(body)
        return True

    def send_logo(self):
        lg = logo()
        if not lg:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", lg[1])
        self.send_header("Cache-Control", "max-age=300")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(lg[0])))
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(lg[0])

    def send_crl(self):
        try:
            with open(CRL, "rb") as f:
                data = f.read(1 << 20)
        except OSError:
            data = b""
        self.send_response(200 if data else 404)
        if data:
            self.send_header("Content-Type", "application/pkix-crl")
            self.send_header("Cache-Control", "max-age=3600")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(data)

    def do_continue(self, client: str, theme: str):
        try:
            n = max(0, min(int(self.headers.get("Content-Length") or 0), 4096))
        except ValueError:
            n = 0
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        get = lambda k: (form.get(k) or [""])[0]  # noqa: E731
        site, path = get("site").strip().lower()[:253], get("path")
        if not path.startswith("/") or path.startswith("//") or len(path) > 1024:
            path = "/"
        ok = token_ok(client, site, get("t"), get("mac")) and not is_ip(site) and ask("continue", client, site).get("ok")
        if not ok:
            body = page(site or "this site", client, why(client, site), theme).encode()
            status = 403
        else:
            inspected = self.client_address[0].removeprefix("::ffff:") in ("127.0.0.1", "::1") \
                and self.headers.get("X-WSA-Scheme") == "https"  # (HTTPS inspection relays it here as plain HTTP)
            scheme = "https" if getattr(self.server, "tls", False) or inspected else "http"
            body = going_page(site, f"{scheme}://{site}{path}", theme, self.lang()).encode()
            status = 200
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self) -> dict:
        try:
            n = max(0, min(int(self.headers.get("Content-Length") or 0), 8192))
        except ValueError:
            n = 0
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        return {k: (v or [""])[0] for k, v in form.items()}

    def _html(self, status: int, text: str):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_request(self, client: str, theme: str):
        lang = self.lang()
        t = T(lang)
        msg = lambda title, text, ok=False: message_page(t[title], site or t["this_site"], t[text], theme, ok, lang)  # noqa: E731
        f = self._form()
        site = f.get("site", "").strip().lower()[:253]
        who = " ".join(f.get("who", "").split())[:80]
        reason = " ".join(f.get("why", "").split())[:500]
        info = why(client, site) if site else {}
        token = token_ok(client, "request|" + site, f.get("t", ""), f.get("mac", ""))
        if not token or not site or is_ip(site) or not requests_on() or info.get("category") in NO_REQUEST:
            return self._html(403, msg("not_sent", "expired"))
        if not reason:
            return self._html(400, msg("not_sent", "say_why"))
        now = time.time()
        # an IPv6 device can take a new address any time: count per /64 (its network), and all together too
        try:
            a = ipaddress.ip_address(client)
            who_key = str(ipaddress.ip_network(f"{a}/64", strict=False)) if a.version == 6 else client
        except ValueError:
            who_key = client
        with _asked_lock:
            if len(_asked) > 5000:
                for k in [k for k, v in _asked.items() if not v or v[-1][0] <= now - 3600]:
                    del _asked[k]
            mine = [x for x in _asked.get(who_key, []) if x[0] > now - 3600]
            if any(x[1] == site for x in mine):
                return self._html(200, msg("already", "already_text", True))
            total = sum(1 for v in _asked.values() for x in v if x[0] > now - 3600)
            if len(mine) >= MAX_REQUESTS or total >= MAX_REQUESTS_ALL:
                return self._html(429, msg("not_sent", "too_many"))
            mine.append((now, site))
            _asked[who_key] = mine
        rec = {"t": int(now), "client": client, "site": site, "category": info.get("category"),
               "group": info.get("group"), "who": who, "why": reason,
               **({"from": info["from"]} if isinstance(info.get("from"), str) else {})}
        try:
            name = f"{int(now)}-{os.urandom(6).hex()}.json"
            tmp = os.path.join(REQUESTS_DIR, "." + name)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as out:
                json.dump(rec, out)
            os.replace(tmp, os.path.join(REQUESTS_DIR, name))
        except OSError as e:
            print(f"blockpage: cannot save a request: {e}", file=sys.stderr)
            return self._html(500, msg("not_sent", "went_wrong"))
        return self._html(200, msg("sent", "sent_text", True))

    def lang(self) -> str:
        return pick_language(self.headers.get("Accept-Language", ""))

    def log_message(self, *args):
        pass


MAX_CONNECTIONS = 200


class Server(ThreadingHTTPServer):
    """At most MAX_CONNECTIONS at once; the TLS handshake happens in the connection's own thread, with a time
    limit (in accept() one silent client would hold up everyone)."""
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, addr, handler, ctx=None, proxied=False):
        super().__init__(addr, handler)
        self.ctx, self.tls, self.slots = ctx, ctx is not None, threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.proxied = proxied

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            if self.ctx:
                request.settimeout(10)
                if self.proxied:   # from the filter on this box: the device's own address first
                    client_address = proxy_line(request, client_address)
                    if client_address is None:
                        self.shutdown_request(request)
                        return
                try:
                    request = self.ctx.wrap_socket(request, server_side=True)
                except (ssl.SSLError, OSError):
                    self.shutdown_request(request)
                    return
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def proxy_line(sock, peer):
    """A PROXY protocol (v1) line, sent by the filter on this box before the device's TLS: the device's address.
    None: not from this box, or not such a line."""
    if peer[0].removeprefix("::ffff:") not in ("127.0.0.1", "::1"):
        return None
    line = b""
    try:
        while not line.endswith(b"\r\n") and len(line) < 108:
            c = sock.recv(1)
            if not c:
                return None
            line += c
    except OSError:
        return None
    parts = line.decode("ascii", "replace").split()
    if len(parts) != 6 or parts[0] != "PROXY" or parts[1] not in ("TCP4", "TCP6"):
        return None
    try:
        ipaddress.ip_address(parts[2])
        return (parts[2], int(parts[4]))
    except ValueError:
        return None


def serve(port: int, tls: bool, host: str = ""):
    ctx = None
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT)
    # HTTPS on this box only: the filter passes connections on with a PROXY line
    Server((host, port), Handler, ctx, proxied=tls and host in ("127.0.0.1", "::1")).serve_forever()


def main():
    http_port = int(os.environ.get("WSA_HTTP_PORT", "80"))
    https_port = int(os.environ.get("WSA_HTTPS_PORT", "8444"))
    https_host = os.environ.get("WSA_HTTPS_HOST", "127.0.0.1")
    threads = [threading.Thread(target=serve, args=(http_port, False), daemon=True)]
    if os.path.exists(CERT) and https_port:
        threads.append(threading.Thread(target=serve, args=(https_port, True, https_host), daemon=True))
    else:
        print(f"blockpage: no certificate at {CERT}, HTTPS off", file=sys.stderr)
    for t in threads:
        t.start()
    print(f"blockpage: serving on {http_port}" + (f" and {https_port}" if len(threads) > 1 else ""),
          file=sys.stderr)
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
