#!/usr/bin/env python3
"""Category corrections: an administrator puts a site in another category (or none), written to the filter's
settings as [[correction]] tables. Against a running dev server (tests/test_webui.sh).
Usage: test_corrections.py URL FILTER_TOML LOG_DIR"""
import http.cookiejar
import json
import sys
import tomllib
import urllib.error
import urllib.request

base, filt, logs = sys.argv[1:4]
fails = 0


def session():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                       urllib.request.ProxyHandler({}))


def call(op, method, path, body=None):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-WSA": "1", "Content-Type": "application/json"})
    try:
        with op.open(req) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def tables():
    with open(filt, "rb") as f:
        return tomllib.load(f).get("correction", [])


ad, hd = session(), session()
call(ad, "POST", "/api/auth/login", {"username": "admin", "password": "admin"})
call(hd, "POST", "/api/auth/login", {"username": "helpdesk", "password": "helpdesk"})
st, x = call(hd, "GET", "/api/corrections")
check("the help desk can see them, with the box's categories", st == 200 and x["items"] == [] and "games" in x["categories"], (st, x))
check("...but not change them", call(hd, "POST", "/api/corrections", {"site": "games-1.example"})[0] == 403)

st, x = call(ad, "POST", "/api/corrections", {"site": "https://www.Games-1.example/page", "category": "", "note": "A shop, not a game"})
check("a site out of its category (address tidied, www. left off)", st == 200 and x["items"][0]["site"] == "games-1.example"
      and x["items"][0]["category"] == "" and x["items"][0]["by"] == "admin" and x["items"][0]["note"] == "A shop, not a game", (st, x))
check("...written for the filter", tables() == [{"site": "games-1.example", "category": ""}], tables())
st, x = call(ad, "POST", "/api/corrections", {"site": "games-1.example", "category": "gambling"})
check("corrected again: one entry, the new category", st == 200 and len(x["items"]) == 1 and tables() == [{"site": "games-1.example", "category": "gambling"}], x)
check("only the box's categories", call(ad, "POST", "/api/corrections", {"site": "x.example", "category": "nonsense"})[0] == 422)
check("not a site name", call(ad, "POST", "/api/corrections", {"site": "not a site"})[0] == 422)
call(ad, "POST", "/api/corrections", {"site": "dating-1.example", "category": "social_networks"})
check("several", [t["site"] for t in tables()] == ["games-1.example", "dating-1.example"], tables())
st, x = call(ad, "DELETE", "/api/corrections/games-1.example")
check("removed", st == 200 and [i["site"] for i in x["items"]] == ["dating-1.example"] and tables() == [{"site": "dating-1.example", "category": "social_networks"}], x)
check("removing one that is not there", call(ad, "DELETE", "/api/corrections/games-1.example")[0] == 404)
call(ad, "DELETE", "/api/corrections/dating-1.example")
check("none left: no tables", tables() == [], tables())
with open(f"{logs}/admin.jsonl") as f:
    acts = [json.loads(ln)["action"] for ln in f if "category-correction" in ln]
check("admin log", "category-correction" in acts and "category-correction-removed" in acts, acts)
sys.exit(1 if fails else 0)
