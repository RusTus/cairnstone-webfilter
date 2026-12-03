#!/usr/bin/env python3
"""Branding API, against a running dev server (see tests/test_webui.sh). Usage: test_branding.py URL"""
import base64
import http.cookiejar
import json
import sys
import urllib.error
import urllib.request

base = sys.argv[1]
fails = 0
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 64


def session(user=None, pw=None):
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                     urllib.request.ProxyHandler({}))
    if user:
        call(op, "POST", "/api/auth/login", {"username": user, "password": pw})
    return op


def raw(op, path):
    try:
        with op.open(urllib.request.Request(base + path)) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def call(op, method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


anon = session()
st, pub = call(anon, "GET", "/api/branding/public")
check("public: no name, no logo at first, no sign-in needed", st == 200 and pub["name"] == "" and pub["logo"] is False, pub)
check("no logo: 404", raw(anon, "/api/branding/logo")[0] == 404)
check("settings need sign-in", call(anon, "GET", "/api/branding")[0] == 401)

ad = session("admin", "admin")
st, b = call(ad, "GET", "/api/branding")
check("defaults from the block page itself", st == 200 and b["defaults"]["block_title"] == "This site is blocked"
      and b["defaults"]["email_tag"] == "Web filter" and "site" in b["placeholders"], b)
check("nothing set yet", all(v == "" for v in b["settings"].values()), b["settings"])

settings = {"name": "Northfield School", "contact": "the IT office, room 12", "theme": "light",
            "block_title": "Not at school, {site}", "block_text": "{organisation} blocks {category}.\n\nAsk {contact}.",
            "warn_title": "", "warn_text": "", "email_from_name": "Northfield IT", "email_tag": "Northfield filter",
            "email_footer": "{organisation} - {contact}"}
st, b = call(ad, "PUT", "/api/branding", settings)
check("saved", st == 200 and b["settings"]["name"] == "Northfield School", b)
check("bad theme refused", call(ad, "PUT", "/api/branding", {**settings, "theme": "pink"})[0] == 422)
check("too long refused", call(ad, "PUT", "/api/branding", {**settings, "name": "x" * 81})[0] == 422)
check("brackets in the subject tag refused", call(ad, "PUT", "/api/branding", {**settings, "email_tag": "a]b"})[0] == 422)
check("public name", call(anon, "GET", "/api/branding/public")[1]["name"] == "Northfield School")

up = lambda data: call(ad, "PUT", "/api/branding/logo", {"data": base64.b64encode(data).decode()})  # noqa: E731
check("SVG refused (can carry scripts)", up(b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>')[0] == 415)
check("too big refused", up(b"\x89PNG\r\n\x1a\n" + b"\0" * 300_000)[0] == 413)
check("not base64 refused", call(ad, "PUT", "/api/branding/logo", {"data": "%%%"})[0] == 422)
st, b = up(PNG)
check("PNG logo saved", st == 200 and b["logo"] is True, b)
st, h, body = raw(anon, "/api/branding/logo")
check("logo served without sign-in, as a PNG", st == 200 and h.get("content-type") == "image/png" and body == PNG, (st, h))

draft = base64.urlsafe_b64encode(json.dumps({"name": "Draft <Name>", "block_title": "Draft title {site}",
                                             "block_text": "Hello {device} <b>x</b>"}).encode()).decode().rstrip("=")
st, h, body = raw(ad, "/api/branding/preview?kind=block&theme=light&d=" + draft)
page = body.decode()
check("preview shows the unsaved draft", st == 200 and "Draft &lt;Name&gt;" in page and "Draft title games.example" in page
      and "Hello 10.0.0.25 &lt;b&gt;x&lt;/b&gt;" in page, page[:400])
check("preview shows the logo", '/api/branding/logo?v=' in page)
check("preview: sandboxed, may be framed by the web UI only",
      "sandbox" in h.get("content-security-policy", "") and h.get("x-frame-options") == "SAMEORIGIN"
      and "script-src" not in h.get("content-security-policy", "") and "x-wsa-preview" not in {k.lower() for k in h}, h)
st, h, body = raw(ad, "/api/branding/preview?kind=warn")
check("warning preview uses the saved settings", st == 200 and "Northfield School" in body.decode()
      and "Continue to the site" in body.decode())
check("other pages still refuse frames", raw(ad, "/")[1].get("x-frame-options") == "DENY")

st, e = call(ad, "GET", "/api/branding/email-preview")
check("email: sender name, subject tag, footer", st == 200 and e["from"].startswith("Northfield IT <")
      and e["subject"].startswith("[Northfield filter ") and "Northfield School - the IT office, room 12" in e["text"], e)

hd = session("helpdesk", "helpdesk")
check("help desk can look", call(hd, "GET", "/api/branding")[0] == 200)
check("help desk cannot change it", call(hd, "PUT", "/api/branding", settings)[0] == 403
      and call(hd, "DELETE", "/api/branding/logo")[0] == 403)
_, log = call(ad, "GET", "/api/adminlog?action=branding")
check("changes in the admin log", any(r.get("what") == "logo" for r in log.get("rows", []))
      and any(r.get("what") == "settings" and "name" in r.get("changed", []) for r in log.get("rows", [])), log)
st, b = call(ad, "DELETE", "/api/branding/logo")
check("logo removed", st == 200 and b["logo"] is False and raw(anon, "/api/branding/logo")[0] == 404)
call(ad, "PUT", "/api/branding", {k: "" for k in settings})  # back to the standard texts for the tests after this
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
