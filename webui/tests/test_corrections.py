#!/usr/bin/env python3
"""Category corrections: an administrator puts a site in another category (or none), written to the filter's
settings as [[correction]] tables. Against a running dev server (tests/test_webui.sh).
Usage: test_corrections.py URL FILTER_TOML LOG_DIR LISTS_DIR"""
import http.cookiejar
import json
import sys
import tomllib
import urllib.error
import urllib.request

base, filt, logs, lists_dir = sys.argv[1:5]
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
# look inside the lists (each test list holds <category>-1.example and <category>-2.example; earlier tests may have
# turned some off, which removes their files)
for c in ("malware", "phishing", "cryptojacking", "gambling", "games", "dating", "social_networks", "warez", "filehosting", "vpn", "doh"):
    with open(f"{lists_dir}/{c}.txt", "w") as f:
        f.write(f"# {c} list (games-2 in a comment)\n{c}-1.example\n0.0.0.0 {c}-2.example\n")
st, r = call(hd, "GET", "/api/lists/search?q=GAMES-2")
check("look inside: the list, the line, the site", st == 200 and r["results"] == [{"category": "games", "line": 3, "entry": "games-2.example",
      "corrected": None}] and r["counts"] == {"games": 1}, (st, r))
st, r = call(hd, "GET", "/api/lists/search?q=games-1")
check("...says when a correction covers it", st == 200 and r["results"][0]["corrected"] == {"site": "games-1.example", "category": ""}, r)
st, r = call(hd, "GET", "/api/lists/search?q=-1.example&category=phishing")
check("...in one list", st == 200 and [x["entry"] for x in r["results"]] == ["phishing-1.example"], r)
st, r = call(hd, "GET", "/api/lists/search?q=-1.example")
check("...or all", st == 200 and len(r["results"]) >= 10 and len(r["counts"]) >= 10, r)
check("...not a name", call(hd, "GET", "/api/lists/search?q=a%20b")[0] == 422 and call(hd, "GET", "/api/lists/search?q=x")[0] == 422)
check("...an unknown list", call(hd, "GET", "/api/lists/search?q=abc&category=nope")[0] == 404)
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
# move all: every site in one list holding a name, as one batch
with open(f"{lists_dir}/games.txt", "a") as f:
    f.write("a-paypay.example\n0.0.0.0 b-paypay.example\nc-paypay.example # again: c-paypay.example\nc-paypay.example\n")
with open(f"{lists_dir}/phishing.txt", "a") as f:
    f.write("b-paypay.example\n")
check("move all: the help desk cannot", call(hd, "POST", "/api/corrections/bulk", {"q": "paypay", "from_category": "games", "category": "phishing"})[0] == 403)
check("...not out of a security list", call(ad, "POST", "/api/corrections/bulk", {"q": "paypay", "from_category": "phishing", "category": ""})[0] == 422)
check("...not a list that is not there", call(ad, "POST", "/api/corrections/bulk", {"q": "paypay", "from_category": "nope", "category": ""})[0] == 404)
check("...only the box's categories", call(ad, "POST", "/api/corrections/bulk", {"q": "paypay", "from_category": "games", "category": "nonsense"})[0] == 422)
st, x = call(ad, "POST", "/api/corrections/bulk", {"q": "PayPay", "from_category": "games", "category": "phishing", "note": "Fakes"})
sites = sorted(t["site"] for t in tables())
check("...each site once; one a security list names stays put", st == 200 and x["moved"] == 2 and x["guarded"] == 1
      and sites == ["a-paypay.example", "c-paypay.example"] and all(t["category"] == "phishing" for t in tables()), (st, x, tables()))
check("...one batch, with what it was", all(i.get("batch") == x["batch"] and i["batch_q"] == "paypay" and i["batch_from"] == "games"
      and i["note"] == "Fakes" for i in x["items"]), x["items"])
st, r = call(hd, "GET", "/api/lists/search?q=a-paypay")
check("...look inside says so", r["results"][0]["corrected"] == {"site": "a-paypay.example", "category": "phishing"}, r)
check("...nothing to move", call(ad, "POST", "/api/corrections/bulk", {"q": "b-paypay", "from_category": "games", "category": ""})[0] == 422)
call(ad, "POST", "/api/corrections", {"site": "dating-1.example", "category": ""})
st, x = call(ad, "DELETE", "/api/corrections/batch/" + x["batch"])
check("removed together, the others kept", st == 200 and x["removed"] == 2 and tables() == [{"site": "dating-1.example", "category": ""}], (st, x, tables()))
check("...a batch that is not there", call(ad, "DELETE", "/api/corrections/batch/nope")[0] == 404)
call(ad, "DELETE", "/api/corrections/dating-1.example")
with open(f"{logs}/admin.jsonl") as f:
    acts = [json.loads(ln)["action"] for ln in f if "category-correction" in ln]
check("admin log", {"category-correction", "category-correction-removed", "category-correction-bulk", "category-correction-bulk-removed"} <= set(acts), acts)
sys.exit(1 if fails else 0)
