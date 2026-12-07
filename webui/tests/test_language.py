#!/usr/bin/env python3
"""Settings, Language against the dev server (see tests/test_webui.sh). Usage: test_language.py URL TMPDIR"""
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

base, tmp = sys.argv[1:3]
fails = 0


def opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))


def head(op, path):
    with op.open(urllib.request.Request(base + path)) as r:
        return {k.lower(): v for k, v in r.headers.items()}


def call(op, method, path, body=None):
    req = urllib.request.Request(base + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with op.open(req) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if r.headers.get_content_type() == "application/json" else raw.decode())
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def session(user, pw):
    op = opener()
    call(op, "POST", "/api/auth/login", {"username": user, "password": pw})
    return op


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


anon, ad, hd = opener(), session("admin", "admin"), session("helpdesk", "helpdesk")
st, f = call(anon, "GET", "/api/format")
check("formats without sign-in (wall screen): the browser's own", st == 200 and f == {"region": "", "clock": ""}, f)
st, L = call(hd, "GET", "/api/settings/language")
check("languages from the block page's texts; each visitor's own by default", st == 200 and L["people"] == "auto"
      and {x["code"] for x in L["languages"]} >= {"en", "es", "fr", "de", "nl", "pt", "it"}
      and any(x["name"] == "Deutsch" for x in L["languages"]) and L["regions"][0]["code"] == "", L)
new = {"people": "auto", "fallback": "es", "region": "en-GB", "clock": "24"}
check("help desk cannot change it", call(hd, "PUT", "/api/settings/language", new)[0] == 403)
check("unknown language refused", call(ad, "PUT", "/api/settings/language", {**new, "people": "xx"})[0] == 422)
check("unknown region refused", call(ad, "PUT", "/api/settings/language", {**new, "region": "fr-FR"})[0] == 422)
check("odd clock refused", call(ad, "PUT", "/api/settings/language", {**new, "clock": "13"})[0] == 422)
call(ad, "PUT", "/api/settings/language", {"people": "en", "fallback": "en", "region": "", "clock": ""})
st, L = call(ad, "PUT", "/api/settings/language", new)
check("saved", st == 200 and L["people"] == "auto" and L["fallback"] == "es" and L["region"] == "en-GB", L)
check("saved for the block page to read (everyone may read it)", oct(os.stat(f"{tmp}/language.json").st_mode & 0o777) == "0o644"
      and json.load(open(f"{tmp}/language.json"))["people"] == "auto")
check("formats follow", call(anon, "GET", "/api/format")[1] == {"region": "en-GB", "clock": "24"})
st, page = call(hd, "GET", "/api/settings/language/preview?lang=fr&kind=block")
check("preview: the block page in French", st == 200 and "Ce site est bloqué" in page and 'lang="fr"' in page, str(page)[:300])
st, page = call(hd, "GET", "/api/settings/language/preview?lang=de&kind=warn")
check("preview: the warning page in German", st == 200 and "Weiter zur Website" in page, str(page)[:300])
h = head(hd, "/api/settings/language/preview?lang=fr&kind=block")
check("preview: may be framed by the web UI only, sandboxed", h.get("x-frame-options") == "SAMEORIGIN"
      and "sandbox" in h.get("content-security-policy", "") and "script-src" not in h.get("content-security-policy", ""), h)
check("preview: unknown language", call(hd, "GET", "/api/settings/language/preview?lang=xx")[0] == 404)
_, log = call(ad, "GET", "/api/adminlog?action=settings")
check("in the admin log", any(x.get("what") == "language" and "people" in x.get("changed", []) for x in log.get("rows", [])), log)
call(ad, "PUT", "/api/settings/language", {"people": "en", "fallback": "en", "region": "", "clock": ""})
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
