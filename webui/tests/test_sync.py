#!/usr/bin/env python3
"""Sites sync across three boxes (see tests/test_sync.sh). Usage: test_sync.py TMPDIR URL_A URL_B URL_C"""
import base64
import http.cookiejar
import json
import os
import signal
import ssl
import subprocess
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


def stop(x):
    with open(f"{tmp}/{x.name}/pid") as f:
        os.kill(int(f.read()), signal.SIGTERM)
    soon(lambda: not up(x), 10)


def start(x):
    subprocess.run(["bash", f"{tmp}/{x.name}/start.sh"], check=True)
    soon(lambda: up(x), 15)
    x.call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})


def up(x):
    try:
        x.op.open(x.url + "/", timeout=2).close()
        return True
    except OSError:
        return False


def member(x, name):
    return next(m for m in x.call("GET", "/api/sync")[1]["members"] if m["name"] == name)


A, B, C = (Box(n, u) for n, u in zip("abc", urls))
for x in (A, B, C):
    x.call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})

# the device detector at each site: one laptop (same MAC) has a different address at A and at B
M1, M2 = "00:00:5e:00:53:10", "00:00:5e:00:53:20"
for name, devs in (("a", {M1: "10.1.0.5"}), ("b", {M1: "10.2.0.7", M2: "10.2.0.9"})):
    with open(f"{tmp}/{name}/sense.json", "w") as f:
        json.dump({"devices": {m: {"mac": m, "first": 1, "last": int(time.time()), "ips": {ip: int(time.time())}}
                               for m, ip in devs.items()}}, f)


def names(x):
    return x.call("GET", "/api/devices/names")[1]["names"]


def saved(x):
    with open(f"{tmp}/{x.name}/state/devices.json") as f:
        return {k: v["name"] for k, v in json.load(f).items()}


A.call("PUT", "/api/devices/10.1.0.5", {"name": "Reception laptop"})
B.call("PUT", "/api/devices/10.2.0.9", {"name": "Lab scanner"})
B.call("PUT", "/api/devices/10.2.0.99", {"name": "Only at B"})      # no MAC known: a name for this site's address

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
check("device names: B got A's name for the laptop (by MAC, at B's own address)",
      soon(lambda: names(B).get("10.2.0.7") == "Reception laptop"), names(B))
check("device names: B's own names were added to the group", soon(lambda: saved(A).get(M2) == "Lab scanner"), saved(A))
check("device names: a name for an address stays at its site",
      names(B).get("10.2.0.99") == "Only at B" and "10.2.0.99" not in saved(A))
check("Sites page counts the shared names", soon(lambda: A.call("GET", "/api/sync")[1]["devices"] == 2))
B.call("PUT", "/api/devices/10.2.0.7", {"name": "Front desk laptop"})
check("a rename on B reaches A", soon(lambda: names(A).get("10.1.0.5") == "Front desk laptop"), names(A))
A.call("PUT", "/api/devices/10.1.0.5", {"name": ""})
check("removing a name on A removes it at B", soon(lambda: "10.2.0.7" not in names(B)), names(B))
A.call("PUT", "/api/devices/10.1.0.5", {"name": "Front desk laptop"})

st, r = B.save(lambda gs: [dict(x, deny=x["deny"] + ["example.org"]) if x["name"] == "Staff" else x for x in gs])
check("B changes Staff (saving a group with no subnets is fine once joined)", st == 200, r)
check("the change reaches A", soon(lambda: "example.org" in A.groups()["Staff"]["deny"]))
check("A's subnets stay", A.groups()["Staff"]["subnets"] == ["10.1.0.0/16"])

_, r = B.call("POST", "/api/sync/code")
st, r = C.call("POST", "/api/sync/join", {"code": r["code"]})
check("C joins through B", st == 200 and len(r["members"]) == 3, r)
check("A learns about C", soon(lambda: len(A.call("GET", "/api/sync")[1]["members"]) == 3))
check("C has the shared policy", "example.org" in C.groups()["Staff"]["deny"])
check("C has the shared device names", soon(lambda: saved(C).get(M1) == "Front desk laptop"), saved(C) if os.path.exists(f"{tmp}/c/state/devices.json") else {})
st, r = A.save(lambda gs: [dict(x, safe_search=True) if x["name"] == "Staff" else x for x in gs])
check("a change on A reaches B and C", soon(lambda: B.groups()["Staff"]["safe_search"] and C.groups()["Staff"]["safe_search"]))
check("all three see each other", soon(lambda: all(
    all(m.get("last_ok") for m in x.call("GET", "/api/sync")[1]["members"] if not m["me"]) for x in (A, B, C))))
_, s = A.call("GET", "/api/sync")
check("status shows who changed what", s["version"]["by"] == "admin" and s["version"]["box"] == "site-a", s["version"])

check("everyone is up to date", soon(lambda: all(m["current"] for m in A.call("GET", "/api/sync")[1]["members"])))

# a box that is offline gets a change as soon as it is back
stop(C)
st, r = A.save(lambda gs: [dict(x, deny=x["deny"] + ["offline.example"]) if x["name"] == "Staff" else x for x in gs])
check("A changes while C is offline", st == 200, r)
check("B gets it", soon(lambda: "offline.example" in B.groups()["Staff"]["deny"]))
check("A shows C as not reachable and not up to date",
      soon(lambda: (lambda m: m.get("error") and not m["current"])(member(A, "site-c"))))
start(C)
t0 = time.time()
check("C gets the change when it is back", soon(lambda: "offline.example" in C.groups()["Staff"]["deny"], 10))
print(f"     (took {time.time() - t0:.1f} s)")
check("A shows C up to date again", soon(lambda: member(A, "site-c")["current"]))

# the latest change wins, not the box that made the most changes while cut off
stop(B)
for i in range(3):
    st, r = C.save(lambda gs: [dict(x, allow=x["allow"] + [f"c{i}.example"]) if x["name"] == "Staff" else x for x in gs])
time.sleep(1.5)
stop(C)
st, r = A.save(lambda gs: [dict(x, allow=["latest.example"]) if x["name"] == "Staff" else x for x in gs])
check("A's change is the latest", st == 200, r)
start(B)
check("B (offline for C's changes too) gets A's latest change", soon(lambda: B.groups()["Staff"]["allow"] == ["latest.example"]))
start(C)
check("C, which made three changes before, also ends on A's latest change",
      soon(lambda: C.groups()["Staff"]["allow"] == ["latest.example"]))
time.sleep(3)
check("and A keeps it", A.groups()["Staff"]["allow"] == ["latest.example"])

cid = next(m["id"] for m in s["members"] if m["name"] == "site-c")
stop(B)            # B is offline while the token changes, and stays away longer than the 7-day grace
stop(C)            # so is C, which is removed meanwhile
st, r = A.call("DELETE", f"/api/sync/members/{cid}")
check("A removes C", st == 200 and len(r["members"]) == 2, r)


def expire_grace():
    path = f"{tmp}/a/state/sync.json"
    for _ in range(20):
        with open(path) as f:
            st_ = json.load(f)
        if st_["prev_token"]["until"] < time.time():
            return True
        st_["prev_token"]["until"] = time.time() - 1
        with open(path + ".t", "w") as f:
            json.dump(st_, f)
        os.replace(path + ".t", path)
        time.sleep(0.5)
    return False


check("(the old token's 7 days are over on A)", expire_grace())
start(C)
check("C, back after the 7 days, finds out it was removed", soon(lambda: not C.call("GET", "/api/sync")[1]["joined"]))
st, r = A.save(lambda gs: [dict(x, allow=["example.net"]) if x["name"] == "Staff" else x for x in gs])
start(B)
check("B, offline through the token change, still gets the change when back",
      soon(lambda: B.groups()["Staff"]["allow"] == ["example.net"]))
check("B no longer lists C", soon(lambda: len(B.call("GET", "/api/sync")[1]["members"]) == 2))
check("B has the new token: B's changes reach A",
      B.save(lambda gs: [dict(x, safe_search=False) if x["name"] == "Staff" else x for x in gs])[0] == 200
      and soon(lambda: not A.groups()["Staff"]["safe_search"]))
time.sleep(2)
check("C no longer gets changes", C.groups()["Staff"]["allow"] == ["latest.example"])

st, r = B.call("POST", "/api/sync/leave")
check("B leaves", st == 200 and not r["joined"], r)
check("A is on its own again", soon(lambda: not A.call("GET", "/api/sync")[1]["joined"]))
check("B keeps the policy it had", B.groups()["Staff"]["allow"] == ["example.net"])
check("changes are in the admin log", '"action": "sync"' in open(f"{tmp}/a/logs/admin.jsonl").read())

sys.exit(1 if fails else 0)
