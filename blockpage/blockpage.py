#!/usr/bin/env python3
"""Block page: what people see when they open a blocked site.

Blocked names resolve to this box, so the browser comes here with the blocked site in its Host header. The
page asks the DNS filter (over its local socket) why that site is blocked for this computer, and says so.
Serves HTTP (port 80) and HTTPS (443, with the box's own certificate - browsers warn for HTTPS sites,
which is unavoidable without installing a certificate on every device).

Standard library only.
"""

import html
import ipaddress
import json
import os
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DNS_SOCKET = os.environ.get("WSA_DNS_SOCKET", "/run/wsa/dns.sock")
THEME = os.environ.get("WSA_THEME", "dark")  # dark | light | auto
CERT = os.environ.get("WSA_CERT", "/etc/wsa/blockpage.pem")

LABELS = {
    "adult": "Adult content",
    "gambling": "Gambling",
    "malware": "Malware",
    "phishing": "Phishing",
    "threats": "Security threat",
    "dating": "Dating",
    "games": "Games",
    "social_networks": "Social networks",
    "warez": "Piracy",
    "ads": "Advertising",
    "deny-list": "Blocked by your administrator",
}


def why(client_ip: str, name: str) -> dict:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            s.connect(DNS_SOCKET)
            s.sendall(f"why {client_ip} {name}\n".encode())
            return json.loads(s.makefile().readline() or "{}")
    except (OSError, ValueError):
        return {}


PALETTES = """
:root{--bg:#12171d;--card:#1b222b;--line:#2c3540;--ink:#e6e9ee;--muted:#9aa5b1;--red:#ff7a68;
--bad-ink:#ff8a7a;--blue:#5b97cc;--shadow:0 1px 3px rgba(0,0,0,.35);--tint:18%;color-scheme:dark}
"""
LIGHT = """--bg:#f4f6f9;--card:#ffffff;--line:#e6e9ee;--ink:#1f2933;--muted:#6b7785;--red:#ff6854;
--bad-ink:#c62f2b;--blue:#447fb3;--shadow:0 1px 3px rgba(20,30,40,.08);--tint:13%;color-scheme:light"""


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
dt{color:var(--muted)}dd{margin:0;word-break:break-all}
.cat{display:inline-block;padding:1px 10px;border-radius:999px;font-weight:600;color:var(--bad-ink);
background:color-mix(in srgb,var(--red) var(--tint),var(--card))}
p{margin:0;color:var(--muted)}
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


def page(site: str, client_ip: str, info: dict, theme: str) -> str:
    cat = info.get("category")
    label = LABELS.get(cat, (cat or "").replace("_", " ").capitalize() or "Filtered")
    when = time.strftime("%Y-%m-%d %H:%M")
    e = html.escape
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Site blocked</title><style>{css(theme)}</style></head><body>
<main class="card"><div class="head"><div class="icon">{SHIELD}</div><div>
<h1>This site is blocked</h1><div class="site">{e(site)}</div></div></div>
<div class="body"><dl>
<dt>Category</dt><dd><span class="cat">{e(label)}</span></dd>
<dt>Policy</dt><dd>{e(info.get("group") or "-")}</dd>
<dt>Your device</dt><dd>{e(client_ip)}</dd>
<dt>Time</dt><dd>{e(when)}</dd>
</dl><p>This network filters websites. If you need this site for your work, contact your administrator
and mention the details above.</p></div></main></body></html>"""


def info_page(site: str, client_ip: str, info: dict, theme: str, own: bool) -> str:
    """Not blocked: either someone opened the filter's own address, or the name is no longer blocked
    (the browser or device still had the old DNS answer cached)."""
    e = html.escape
    if own:
        title, text = "Web filter", ("This is the web filter for this network. The management interface is "
                                     "not available here yet.")
    else:
        title, text = "This site is not blocked", ("It may have been blocked a moment ago. Close the tab and "
                                                   "open the site again; if this page comes back, restart "
                                                   "the browser.")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>{e(title)}</title><style>{css(theme)}</style></head><body>
<main class="card info"><div class="head"><div class="icon">{SHIELD_OK}</div><div>
<h1>{e(title)}</h1><div class="site">{e(site)}</div></div></div>
<div class="body"><dl>
<dt>Policy</dt><dd>{e(info.get("group") or "-")}</dd>
<dt>Your device</dt><dd>{e(client_ip)}</dd>
</dl><p>{e(text)}</p></div></main></body></html>"""


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


class Handler(BaseHTTPRequestHandler):
    server_version = "blockpage"
    sys_version = ""

    def do_GET(self):
        host = (self.headers.get("Host") or "").strip().lower()[:253]
        site = host if host.startswith("[") else host.split(":")[0]
        site = site or "this site"
        client = self.client_address[0].removeprefix("::ffff:")
        theme = THEME
        if "theme=light" in self.path:
            theme = "light"
        elif "theme=dark" in self.path:
            theme = "dark"
        info = why(client, site)
        own = is_ip(site) or site == "this site"
        # no answer from the filter: a name that led here was blocked, so say so
        if info.get("blocked") or (not info and not own):
            status, text = 403, page(site, client, info, theme)
        else:
            status, text = 200, info_page(site, client, info, theme, own)
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_HEAD = do_GET

    def log_message(self, *args):
        pass


def serve(port: int, tls: bool):
    srv = ThreadingHTTPServer(("", port), Handler)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


def main():
    http_port = int(os.environ.get("WSA_HTTP_PORT", "80"))
    https_port = int(os.environ.get("WSA_HTTPS_PORT", "443"))
    threads = [threading.Thread(target=serve, args=(http_port, False), daemon=True)]
    if os.path.exists(CERT) and https_port:
        threads.append(threading.Thread(target=serve, args=(https_port, True), daemon=True))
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
