#!/usr/bin/env python3
"""The sign-in page for devices the domain does not know (signin.py): off unless turned on, the password checked by
the directory (ldap3's offline mock, tests/ldap_mock.json), the device's policy group from the person's groups, only
for that device and that long, sign out, the limits on wrong tries, and who may not use it. In-process, no server.
Usage: test_signin.py"""
import asyncio
import json
import os
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
tmp = tempfile.mkdtemp()
for d in ("state", "logs", "spool"):
    os.makedirs(os.path.join(tmp, d))
with open(tmp + "/filter.toml", "w") as f:
    f.write('[[group]]\nname = "Students"\nsubnets = ["10.0.0.0/8"]\nad_groups = ["Students"]\nblock_categories = ["games"]\n'
            '[[group]]\nname = "Guests"\nsubnets = ["10.0.0.0/8"]\ncaptive = true\nblock_categories = ["games", "social_networks"]\n')
with open(tmp + "/directory.json", "w") as f:
    json.dump({"kind": "ad", "servers": ["dc1.school.local"], "security": "ldaps", "base": "DC=school,DC=local",
               "bind_user": "cn=svc-filter,ou=Service,dc=school,dc=local", "bind_password": "svc-pass"}, f)
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1", WSA_FILTER=tmp + "/filter.toml",
                  WSA_REQUESTS_DIR=tmp + "/spool", WSA_REQUESTS_CONF=tmp + "/requests.json", WSA_RELOAD="true",
                  WSA_DIRECTORY_CONF=tmp + "/directory.json", WSA_LDAP_MOCK=os.path.join(here, "ldap_mock.json"),
                  WSA_ASSIGN_FILE=tmp + "/state/assign.json", WSA_BRANDING=tmp + "/branding.json")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from wsaweb import auth, devices, signin, staffstatus, users  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


app = FastAPI()
app.include_router(signin.router)
app.dependency_overrides[auth.admin_user] = lambda: "admin"
MACS = {"10.0.0.50": "02:00:00:00:00:50"}
real_ident = devices.Ident


class FakeIdent:
    sense: dict = {}

    def __init__(self):
        self.mac_of = dict(MACS)

    def name_maps(self):
        return {}, {}


devices.Ident = FakeIdent
users.device_names = lambda ident: {}


async def req(ip, method, path, body=None, headers=None):
    tr = httpx.ASGITransport(app=app, client=(ip, 40000))
    async with httpx.AsyncClient(transport=tr, base_url="https://filter.example.com:8443") as c:
        r = await c.request(method, path, json=body, headers=headers or {})
        return r.status_code, r.json()


def run(*a, **k):
    return asyncio.run(req(*a, **k))


def assigned():
    try:
        with open(tmp + "/state/assign.json") as f:
            return json.load(f)
    except OSError:
        return {}


PHONE = "10.0.0.50"
st, r = run(PHONE, "GET", "/api/signin/me")
check("off unless turned on", st == 200 and r["enabled"] is False and r["signed_in"] is None, r)
st, _ = run(PHONE, "POST", "/api/signin", {"user": "sstudent", "password": "sam-pass"})
check("...and then nobody can sign in", st == 404, st)
st, r = run("10.0.0.1", "PUT", "/api/signin/settings", {"enabled": True, "hours": 4})
check("turned on in Settings", st == 200 and r["enabled"] and r["hours"] == 4 and r["url"] == "https://filter.example.com:8443/signin", r)
with open(tmp + "/requests.json") as f:
    check("...the block page learns where it is", json.load(f).get("signin_url") == "https://filter.example.com:8443")
check("...and which devices have nobody signed in", staffstatus.build().get("signin") is True and staffstatus.build()["named"] == [])

st, r = run(PHONE, "POST", "/api/signin", {"user": "sstudent", "password": "wrong"})
check("a wrong password: refused", st == 401, (st, r))
t0 = time.time()
st, r = run(PHONE, "POST", "/api/signin", {"user": "SStudent", "password": "sam-pass"})
b = users.bindings().get(PHONE, {})
check("the right one: signed in, the person's own groups from the directory", st == 200 and r["signed_in"]
      and r["signed_in"]["user"] == "SCHOOL\\sstudent" and r["signed_in"]["name"] == "Sam Student"
      and b.get("how") == "signin" and b.get("groups") == ["Students"], (r, b))
check("...for the hours chosen, on this device's network card", 4 * 3600 - 5 <= b["until"] - t0 <= 4 * 3600 + 5
      and b["mac"] == MACS[PHONE], b)
check("...the device gets their policy group", assigned().get(PHONE) == "Students" and r["group"] == "Students", (assigned(), r))
check("...never the password", "sam-pass" not in open(users.USERS_FILE).read())
check("...listed in Settings", run("10.0.0.1", "GET", "/api/signin/settings")[1]["count"] == 1)
check("...and no longer offered the link", PHONE in staffstatus.build()["named"])
with open(staffstatus.path()) as f:
    check("...the block page knows at once (a phone's sign-in sheet closes on its next check)", PHONE in json.load(f)["named"])

MACS[PHONE] = "02:00:00:00:00:99"
users.write_assign()
check("another device that gets the address is not taken for them", PHONE not in assigned(), assigned())
MACS[PHONE] = "02:00:00:00:00:50"
users.write_assign()

st, r = run(PHONE, "POST", "/api/signin/out")
check("Sign out: back to the network's policy", st == 200 and r["signed_in"] is None and PHONE not in assigned(), (r, assigned()))
run(PHONE, "POST", "/api/signin", {"user": "sstudent", "password": "sam-pass"})
b = users.bindings()[PHONE]
check("it ends by itself", not users.is_current(b, b["until"] + 1) and users.is_current(b, b["until"] - 60))

# a PC signed in to the domain keeps its person
with users._LOCK:
    d = users._load()
    d["bindings"]["10.0.0.60"] = {"user": "ateacher", "domain": "SCHOOL", "t": int(time.time()), "how": "kerberos", "dc": "DC1"}
    users._save()
st, r = run("10.0.0.60", "POST", "/api/signin", {"user": "sstudent", "password": "sam-pass"})
check("a PC signed in to the domain: not here", st == 409 and "ateacher" in r["detail"], (st, r))
st, r = run("127.0.0.1", "POST", "/api/signin", {"user": "sstudent", "password": "sam-pass"})
check("...nor the box itself", st == 403, st)

# wrong tries: per account (well under a domain's lockout), per address
for i in range(5):
    run(f"10.0.1.{i}", "POST", "/api/signin", {"user": "ateacher", "password": "guess"})
st, r = run("10.0.1.9", "POST", "/api/signin", {"user": "ateacher", "password": "ann-pass"})
check("five wrong tries for an account: it waits, from any device", st == 429, (st, r))
for i in range(10):
    run("10.0.2.1", "POST", "/api/signin", {"user": f"nobody{i}", "password": "guess"})
st, r = run("10.0.2.1", "POST", "/api/signin", {"user": "itech", "password": "ian-pass"})
check("ten from one device: that device waits", st == 429, (st, r))
st, r = run("10.0.2.2", "POST", "/api/signin", {"user": "itech", "password": "ian-pass"})
check("...others still can", st == 200 and r["signed_in"]["user"] == "SCHOOL\\itech", (st, r))

st, r = run("10.0.0.1", "POST", "/api/signin/settings/out", {"ip": "10.0.2.2"})
check("an administrator can end one", st == 200 and not users.is_current(users.bindings()["10.0.2.2"]), r)
with open(os.path.join(tmp, "logs", "admin.jsonl")) as f:
    acts = [json.loads(x).get("action") for x in f]
check("the Admin log has the sign-ins", acts.count("device-sign-in") == 3 and "device-sign-out" in acts
      and "signin-page-on" in acts, acts)
check("Settings says which groups ask devices to sign in", run("10.0.0.1", "GET", "/api/signin/settings")[1]["captive"] == ["Guests"])
from wsaweb import policy  # noqa: E402
g = {x["name"]: x for x in policy.get_policy("admin")["groups"]}
check("...the group setting is kept by the Policy page", g["Guests"]["captive"] is True and g["Students"]["captive"] is False, g)
now = int(time.time())
quiet = {"last": now - 30, "first": now - 86400, "last_event": now - 5 * 3600}
busy = {"last": now - 30, "first": now - 86400, "last_event": now - 60}
check("a domain controller with no sign-ins for hours while another has them: Late",
      "No sign-ins for 5 hours" in (users.dc_state(quiet, {"A": quiet, "B": busy}, now)["late"] or ""))
check("...not when it is the only one (a quiet weekend)", users.dc_state(quiet, {"A": quiet}, now)["late"] is None)
check("...not when it is not reporting at all (that has its own badge)",
      users.dc_state(dict(quiet, last=now - 600), {"A": quiet, "B": busy}, now)["late"] is None)
check("the open paths: only the sign-in page's own", "/api/signin/settings" not in signin.OPEN_PATHS
      and "/api/signin" in signin.OPEN_PATHS)

print("sign-in page checks:", "all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
