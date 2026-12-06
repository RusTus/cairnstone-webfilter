#!/usr/bin/env python3
"""The "Why?" API against a running dev server with the fake filter socket (see tests/test_webui.sh).
Usage: test_explain.py URL"""
import http.cookiejar
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

base = sys.argv[1]
fails = 0
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))


def call(method, path, body=None):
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


check("needs sign-in", call("GET", "/api/explain?client=192.0.2.10&name=x.example")[0] == 401)
call("POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
q = lambda c, n: call("GET", "/api/explain?" + urllib.parse.urlencode({"client": c, "name": n}))  # noqa: E731
st, d = q("192.0.2.10", "www.Malware-1.example.")
check("help desk can ask; the filter's steps come back", st == 200 and d["verdict"] == "block"
      and [s["step"] for s in d["steps"]] == ["allow", "deny", "doh", "categories"], d)
cat = d["steps"][-1] if st == 200 else {}
check("list line and source added", cat.get("line") == 1 and cat.get("sources") and "malware" in json.dumps(cat), cat)
check("who: signed-in user and names", st == 200 and "who" in d and "names" in d["who"] and d["client"] == "192.0.2.10", d)
check("bad address refused", q("nope", "x.example")[0] == 422)
check("bad name refused", q("192.0.2.10", "x y")[0] == 422 and q("192.0.2.10", "localhost")[0] == 422)
st, d = call("GET", "/api/explain/all?name=" + urllib.parse.quote("https://www.Malware-1.example/some/page"))
g = (d.get("groups") or [{}])[0] if st == 200 else {}
check("check a site for every group: one answer per group", st == 200 and d["name"] == "www.malware-1.example"
      and g.get("group") and g.get("verdict") == "block", (st, d))
check("...with the list line", (g.get("steps") or [{}])[-1].get("line") == 1, g)
check("...a bad name is refused", call("GET", "/api/explain/all?name=x%20y")[0] == 422)
print("all ok" if not fails else f"{fails} FAILED")
sys.exit(1 if fails else 0)
