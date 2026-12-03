#!/usr/bin/env python3
"""Sites sync across three boxes (see tests/test_sync.sh). Usage: test_sync.py TMPDIR URL_A URL_B URL_C"""
import base64
import http.cookiejar
import json
import ssl
import sys
import time
import urllib.error
import urllib.request

tmp, urls = sys.argv[1], sys.argv[2:5]
fails = 0


class Box:
    def __init__(self, name, url):
        self.name, self.url = name, url
        ctx = ssl.create_default_context(cafile=f"{tmp}/{name}/cert.pem")   # the test trusts each box's own cert
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                              urllib.request.HTTPSHandler(context=ctx), urllib.request.ProxyHandler({}))

    def call(self, method, path, body=None):
        req = urllib.request.Request(self.url + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with self.op.open(req) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def groups(self):
        return {g["name"]: g for g in self.call("GET", "/api/policy")[1]["groups"]}

    def save(self, change):
        _, p = self.call("GET", "/api/policy")
        gs = change(p["groups"])
        return self.call("PUT", "/api/policy", {"version": p["version"], "groups": gs})


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def soon(fn, secs=12):
    end = time.time() + secs
    while time.time() < end:
        try:
            if fn():
                return True
        except (KeyError, StopIteration, TypeError):
            pass
        time.sleep(0.3)
    return False


A, B, C = (Box(n, u) for n, u in zip("abc", urls))
for x in (A, B, C):
    x.call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})

# before joining: A has a Staff group; B covers its own subnet
st, r = A.save(lambda gs: gs + [{**gs[0], "name": "Staff", "subnets": ["10.1.0.0/16"], "allow": [], "deny": []}])
check("A: add a Staff group", st == 200, r)
st, r = B.save(lambda gs: [{**gs[0], "subnets": ["10.2.0.0/16"]}])
check("B: its own subnets", st == 200, r)

check("a code needs this box's address", A.call("POST", "/api/sync/code")[0] == 422)
check("a strange address is refused", A.call("PUT", "/api/sync/url", {"url": "http://x"})[0] == 422)
for x, u in zip((A, B, C), urls):
    check(f"{x.name}: address set", x.call("PUT", "/api/sync/url", {"url": u})[0] == 200)

st, r = A.call("POST", "/api/sync/code")
code = r["code"]
check("join code", st == 200 and code.startswith("join1.") and r["until"] > time.time(), r)
check("not a code", B.call("POST", "/api/sync/join", {"code": "hello"})[0] == 422)
raw = json.loads(base64.urlsafe_b64decode(code[6:] + "=" * (-len(code[6:]) % 4)))
bad = "join1." + base64.urlsafe_b64encode(json.dumps({**raw, "p": "0" * 64}).encode()).decode()
st, r = B.call("POST", "/api/sync/join", {"code": bad})
check("a code with the wrong key is refused before anything is sent", st == 502 and "key" in r["detail"], r)
st, r = B.call("POST", "/api/sync/join", {"code": code})
check("B joins A", st == 200 and r["joined"] and len(r["members"]) == 2, r)
check("the code works once", C.call("POST", "/api/sync/join", {"code": code})[0] == 502)

g = B.groups()
check("B got A's groups", list(g) == list(A.groups()), list(g))
check("B kept its own subnets", g["Everyone"]["subnets"] == ["10.2.0.0/16"], g["Everyone"])
check("a new group applies to nobody at B until it gets subnets there", g["Staff"]["subnets"] == [], g["Staff"])
check("A still has its subnets", A.groups()["Staff"]["subnets"] == ["10.1.0.0/16"])

st, r = B.save(lambda gs: [dict(x, deny=x["deny"] + ["example.org"]) if x["name"] == "Staff" else x for x in gs])
check("B changes Staff (saving a group with no subnets is fine once joined)", st == 200, r)
check("the change reaches A", soon(lambda: "example.org" in A.groups()["Staff"]["deny"]))
check("A's subnets stay", A.groups()["Staff"]["subnets"] == ["10.1.0.0/16"])

_, r = B.call("POST", "/api/sync/code")
st, r = C.call("POST", "/api/sync/join", {"code": r["code"]})
check("C joins through B", st == 200 and len(r["members"]) == 3, r)
check("A learns about C", soon(lambda: len(A.call("GET", "/api/sync")[1]["members"]) == 3))
check("C has the shared policy", "example.org" in C.groups()["Staff"]["deny"])
st, r = A.save(lambda gs: [dict(x, safe_search=True) if x["name"] == "Staff" else x for x in gs])
check("a change on A reaches B and C", soon(lambda: B.groups()["Staff"]["safe_search"] and C.groups()["Staff"]["safe_search"]))
check("all three see each other", soon(lambda: all(
    all(m.get("last_ok") for m in x.call("GET", "/api/sync")[1]["members"] if not m["me"]) for x in (A, B, C))))
_, s = A.call("GET", "/api/sync")
check("status shows who changed what", s["version"]["by"] == "admin" and s["version"]["box"] == "site-a", s["version"])

cid = next(m["id"] for m in s["members"] if m["name"] == "site-c")
st, r = A.call("DELETE", f"/api/sync/members/{cid}")
check("A removes C", st == 200 and len(r["members"]) == 2, r)
check("C finds out it was removed", soon(lambda: not C.call("GET", "/api/sync")[1]["joined"]))
check("B no longer lists C", soon(lambda: len(B.call("GET", "/api/sync")[1]["members"]) == 2))
st, r = A.save(lambda gs: [dict(x, allow=["example.net"]) if x["name"] == "Staff" else x for x in gs])
check("after the token change, A and B still sync", soon(lambda: B.groups()["Staff"]["allow"] == ["example.net"]))
time.sleep(2)
check("C no longer gets changes", C.groups()["Staff"]["allow"] == [])

st, r = B.call("POST", "/api/sync/leave")
check("B leaves", st == 200 and not r["joined"], r)
check("A is on its own again", soon(lambda: not A.call("GET", "/api/sync")[1]["joined"]))
check("B keeps the policy it had", B.groups()["Staff"]["allow"] == ["example.net"])
check("changes are in the admin log", '"action": "sync"' in open(f"{tmp}/a/logs/admin.jsonl").read())

sys.exit(1 if fails else 0)
