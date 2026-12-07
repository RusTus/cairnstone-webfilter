#!/usr/bin/env python3
"""The phone app (phone.py): setting a phone up with a one-time code, its own key, the empty signed push for a new
request, the list and answers from the phone; and through the away port (away.py) only when allowed, only from the
office address it was opened at, with the answers carried out by the main process. In-process, no server.
Usage: test_phone.py"""
import asyncio
import base64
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
    f.write('[[group]]\nname = "Office"\nsubnets = ["10.0.0.0/8"]\nblock_categories = ["games"]\n')
os.environ.update(WSA_STATE_DIR=tmp + "/state", WSA_LOG_DIR=tmp + "/logs", WSA_DEV="1", WSA_FILTER=tmp + "/filter.toml",
                  WSA_DNS_BIN=os.path.join(here, "fake_wsa_dns.py"), WSA_REQUESTS_DIR=tmp + "/spool",
                  WSA_REQUESTS_CONF=tmp + "/requests.json", WSA_RELOAD="true")
sys.path.insert(0, os.path.join(here, ".."))
import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from wsaweb import auth, away, extension, phone, requests  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


OFFICE = "https://filter.example.com:8443"
extension._save({"enabled": True, "token": "t", "box": OFFICE, "away": "https://filter.example.com:8444"})
web = FastAPI()
web.include_router(phone.router)
web.dependency_overrides[auth.admin_user] = lambda: "admin"


async def req(method, path, body=None, headers=None, app=None, base=OFFICE):
    tr = httpx.ASGITransport(app=app or web, client=("10.0.0.5", 40000))
    async with httpx.AsyncClient(transport=tr, base_url=base) as c:
        r = await c.request(method, path, json=body, headers=headers or {})
        try:
            return r.status_code, r.json(), r
        except ValueError:
            return r.status_code, r.content, r


def run(*a, **k):
    return asyncio.run(req(*a, **k))


def ask(site, client="10.0.0.7"):
    with open(os.path.join(tmp, "spool", f"{time.time_ns()}.json"), "w") as f:
        json.dump({"client": client, "t": int(time.time()), "site": site, "group": "Office", "who": "Pat",
                   "why": "For a supplier", "category": "games"}, f)


# ---- setting up
st, p1, _ = run("POST", "/api/phone/pairs")
check("Settings makes a one-time code", st == 200 and len(p1.get("code", "")) >= 20 and p1["expires"] > time.time(), p1)
st, r, _ = run("POST", "/api/phone/pair", {"code": "not-a-code", "name": "x"})
check("a wrong code: refused", st == 403, st)
st, me, _ = run("POST", "/api/phone/pair", {"code": p1["code"], "name": "  Pixel   8  "}, {"Origin": OFFICE})
check("the phone gets its own key", st == 200 and me.get("key", "").startswith(me.get("id", "?") + ".") and me["user"] == "admin"
      and me["name"] == "Pixel 8", me)
st, _, _ = run("POST", "/api/phone/pair", {"code": p1["code"], "name": "again"})
check("...the code works once", st == 403, st)
saved = phone.phones()[me["id"]]
check("...only a hash of the key is kept, with the address it was opened at", saved["key"] != me["key"].split(".", 1)[1]
      and len(saved["key"]) == 64 and saved["origin"] == OFFICE, saved)
check("...the file is for root only", oct(os.stat(phone.PHONES).st_mode & 0o777) == "0o600", oct(os.stat(phone.PHONES).st_mode))
H = {"X-WSA-Phone": me["key"]}
st, r, _ = run("GET", "/api/phone/me", None, H)
pub = base64.urlsafe_b64decode(r.get("vapid", "") + "==")
check("the phone asks who it is: the box's push key", st == 200 and len(pub) == 65 and pub[0] == 4 and r["away"] == "", r)
st, _, _ = run("GET", "/api/phone/me", None, {"X-WSA-Phone": me["id"] + ".wrong"})
check("...not with a wrong key", st == 401, st)
st, _, _ = run("PUT", "/api/phone/push", {"endpoint": "http://push.example/x"}, H)
check("a push address must be HTTPS", st == 422, st)
EP = "https://fcm.googleapis.com/fcm/send/abc123"
st, _, _ = run("PUT", "/api/phone/push", {"endpoint": EP}, H)
check("...notifications on", st == 200 and phone.phones()[me["id"]]["push"]["endpoint"] == EP)

# ---- the push: empty, signed, only for new requests
sent = []


class Resp:
    status = 201

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_open(rq, timeout=0):
    sent.append(rq)
    return Resp()


phone.urllib.request.urlopen = fake_open
ask("games.example")
check("the first look only remembers", phone.check_new() is False and not sent, len(sent))
check("...nothing new, nothing sent", phone.check_new() is False and not sent)
ask("play.example")
check("a new request: a push to each phone", phone.check_new() is True and len(sent) == 1, len(sent))
rq = sent[0]
auth_h = rq.get_header("Authorization") or ""
check("...to the phone's push address, empty", rq.full_url == EP and rq.data == b"" and rq.get_header("Ttl") == "3600", rq.headers)
try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    t = auth_h.split("t=", 1)[1].split(",", 1)[0]
    k = auth_h.split("k=", 1)[1]
    head, body, sig = t.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=="))
    raw = base64.urlsafe_b64decode(sig + "==")
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), base64.urlsafe_b64decode(k + "=="))
    key.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
               f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    ok = claims["aud"] == "https://fcm.googleapis.com" and claims["sub"] == OFFICE and claims["exp"] > time.time()
except Exception as e:  # noqa: BLE001
    ok, claims = False, e
check("...signed with the box's own key (VAPID), for the push service only", ok, claims)


class Gone(Exception):
    pass


def gone(rq, timeout=0):
    raise phone.urllib.error.HTTPError(rq.full_url, 410, "Gone", {}, None)


phone.urllib.request.urlopen = gone
check("a phone that dropped notifications: forgotten", phone.send(me["id"], phone.phones()[me["id"]]) == "gone"
      and "push" not in phone.phones()[me["id"]])
phone.urllib.request.urlopen = fake_open

# ---- the list and the answers
st, r, _ = run("GET", "/api/phone/requests", None, H)
sites = [x["site"] for x in r.get("pending", [])]
check("the phone lists the waiting requests, newest first", st == 200 and sites == ["play.example", "games.example"]
      and r["pending"][0]["who"] == "Pat" and r["pending"][0]["device"], r)
rid = r["pending"][1]["id"]
st, r, _ = run("POST", f"/api/phone/requests/{rid}", {"decision": "maybe"}, H)
check("an answer is Allow or Decline", st == 422, st)
st, r, _ = run("POST", f"/api/phone/requests/{rid}", {"decision": "decline"}, H)
check("...declined from the phone, as its administrator", st == 200 and r.get("status") == "declined"
      and r.get("by") == "admin (phone)", r)
st, r, _ = run("POST", f"/api/phone/requests/{rid}", {"decision": "decline"}, H)
check("...only once", st == 409, st)

# ---- through the away port: off unless ticked
AH = {**H, "Origin": OFFICE}
st, _, _ = run("GET", "/api/phone/requests", None, AH, app=away.app, base="https://filter.example.com:8444")
check("away port: phones refused while it is off", st == 404, st)
st, r, _ = run("PUT", "/api/phone/settings", {"away": True})
check("...ticked in Settings", st == 200 and phone.away_on())
st, r, resp = run("OPTIONS", "/api/phone/requests", None, {"Origin": OFFICE, "Access-Control-Request-Method": "GET",
                  "Access-Control-Request-Headers": "x-wsa-phone"}, app=away.app)
check("...the phone app may ask from the office address", st == 204 and resp.headers.get("access-control-allow-origin") == OFFICE
      and "X-WSA-Phone" in resp.headers.get("access-control-allow-headers", ""), (st, dict(resp.headers)))
st, _, _ = run("OPTIONS", "/api/phone/requests", None, {"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"},
               app=away.app)
check("...not from another page", st == 403, st)
st, _, resp = run("GET", "/api/phone/requests", None, {"X-WSA-Phone": me["id"] + ".wrong", "Origin": OFFICE}, app=away.app)
check("...not without its key", st == 401, st)
st, r, _ = run("GET", "/api/phone/me", None, AH, app=away.app)
check("...the phone hears the away address", st == 200 and r.get("away") == "https://filter.example.com:8444", r)
phone.write_view()
st, r, resp = run("GET", "/api/phone/requests", None, AH, app=away.app)
check("...the waiting requests, from the list the main process keeps", st == 200
      and [x["site"] for x in r.get("pending", [])] == ["play.example"]
      and resp.headers.get("access-control-allow-origin") == OFFICE, r)
rid = r["pending"][0]["id"]
st, r, _ = run("POST", f"/api/phone/requests/{rid}", {"decision": "allow", "span": "1h"}, AH, app=away.app)
check("...an answer is left for the main process", st == 200 and r == {"queued": True}, r)
st, _, _ = run("POST", "/api/phone/requests/../x", {"decision": "allow"}, AH, app=away.app)
check("...never a path for a request id", st in (404, 422), st)
check("...which carries it out", phone.drain() == 1, phone._errors)
done = next(x for x in requests.collect() if x["id"] == rid)
check("...allowed for an hour, as the phone's administrator", done["status"] == "allowed" and done["by"] == "admin (phone)"
      and done.get("until", 0) > time.time() + 3000, done)
for path in ("/api/phone/phones", "/api/phone/pairs", "/api/phone/settings"):
    st, _, _ = run("GET" if path.endswith("phones") else "POST", path, None, AH, app=away.app)
    check(f"...never the administrator's part ({path})", st in (404, 405), st)

# ---- the Assistant from the phone: off unless ticked, office network only, as the phone's administrator
from wsaweb import assistant  # noqa: E402

st, r, _ = run("POST", "/api/phone/ask", {"question": "Intrusion attempts this month?"}, H)
check("Assistant from the phone: off unless ticked", st == 403 and not phone.assistant_on(), (st, r))
was_away = phone.away_on()
st, r, _ = run("PUT", "/api/phone/settings", {"assistant": True})
check("...ticked in Settings (the away setting left as it was)", st == 200 and phone.assistant_on() and r["assistant"] is True
      and phone.away_on() == was_away, r)
st, r, _ = run("POST", "/api/phone/ask", {"question": "Intrusion attempts this month?"}, H)
check("...the Assistant's own rules still apply (turned off there)", st == 409 and "turned off" in r.get("detail", ""), (st, r))
seen = {}
real_start, real_job = assistant.start, assistant.job_for
assistant.start = lambda body, user, via="": seen.update(q=body.question, hist=len(body.history), user=user, via=via) or {"id": "j1", "status": "running"}
assistant.job_for = lambda jid, user: seen.update(jid=jid, juser=user) or {"id": jid, "status": "done", "answer": "Three."}
st, r, _ = run("POST", "/api/phone/ask", {"question": "Intrusion attempts this month?", "history": [{"q": "a", "a": "b"}]}, H)
check("...asked as the phone's administrator, marked as from this phone", st == 200 and r["id"] == "j1" and seen.get("user") == "admin"
      and seen.get("via") == "phone: Pixel 8" and seen.get("hist") == 1, seen)
st, r, _ = run("GET", "/api/phone/ask/j1", None, H)
check("...and the answer fetched the same way", st == 200 and r.get("answer") == "Three." and seen.get("juser") == "admin", r)
check("...not without the phone's key", run("POST", "/api/phone/ask", {"question": "x"}, {"X-WSA-Phone": "nope.nope"})[0] == 401)
check("...an empty question refused", run("POST", "/api/phone/ask", {"question": ""}, H)[0] == 422)
st, _, _ = run("POST", "/api/phone/ask", {"question": "x"}, {**H, "Origin": OFFICE}, app=away.app,
               base="https://filter.example.com:8444")
check("...never through the away port", st in (404, 405), st)
check("...open from any network like the phone's other paths", phone.open_path("/api/phone/ask")
      and phone.open_path("/api/phone/ask/abc") and not phone.open_path("/api/phone/ask/a/b"))
assistant.start, assistant.job_for = real_start, real_job
st, r, _ = run("PUT", "/api/phone/settings", {"assistant": False})
check("...and off again", st == 200 and not phone.assistant_on())

# ---- the main web interface lets phones in from any network, only to their own part
check("phone paths skip the 'only some networks' setting", all(phone.open_path(p) for p in (
    "/phone/", "/phone/sw.js", "/api/phone/pair", "/api/phone/me", "/api/phone/requests", "/api/phone/requests/abc")))
check("...but not Settings, Phone app", not any(phone.open_path(p) for p in (
    "/api/phone/pairs", "/api/phone/phones", "/api/phone/settings", "/api/phone/phones/x/test", "/api/phones")))

# ---- alerts on the phone: the wall screen's, at the level each phone asked for, with quick actions
from wsaweb import policy, quarantine, wall  # noqa: E402

now = int(time.time())
FEED = {"alerts": [
    {"id": "sec|10.0.0.9|phish.example", "kind": "security", "level": "critical", "device": "10.0.0.9", "site": "phish.example",
     "category": "phishing", "count": 2, "first": now - 60, "last": now},
    {"id": "big|10.0.0.8", "kind": "big_upload", "level": "serious", "device": "10.0.0.8", "site": "files.example",
     "bytes": 3e9, "first": now - 600, "last": now - 300},
    {"id": "svc|wsa-dns", "kind": "service", "level": "critical", "box": True, "service": "wsa-dns", "state": "failed",
     "first": now, "last": now},
    {"id": "req|x", "kind": "request", "level": "warning", "device": "10.0.0.7", "site": "games.example", "first": now, "last": now}]}
phone.feed = lambda: FEED
st, me2, _ = run("POST", "/api/phone/pair", {"code": run("POST", "/api/phone/pairs")[1]["code"], "name": "Second"}, {"Origin": OFFICE})
H2 = {"X-WSA-Phone": me2["key"]}
run("PUT", "/api/phone/push", {"endpoint": EP}, H2)
st, r, _ = run("GET", "/api/phone/requests", None, H2)
check("a phone hears the critical alerts unless it asks for more", st == 200 and r["level"] == "critical"
      and [a["id"] for a in r["alerts"]] == ["sec|10.0.0.9|phish.example", "svc|wsa-dns"], r.get("alerts"))
a0 = r["alerts"][0]
check("...in words, with what can be done (not Block site for one blocked already)", a0["text"].startswith("Phishing blocked: 10.0.0.9") and a0["actions"] == ["handled"]
      and r["alerts"][1]["actions"] == [] and r["admin"] is True, r["alerts"])
st, _, _ = run("PUT", "/api/phone/alerts", {"level": "loud"}, H2)
st2, _, _ = run("PUT", "/api/phone/alerts", {"level": "serious"}, H2)
st, r, _ = run("GET", "/api/phone/requests", None, H2)
check("...more when it asks (never the access requests: they have their own list)", st2 == 200
      and len(r["alerts"]) == 3 and all(a["kind"] != "request" for a in r["alerts"]), r.get("alerts"))
sent.clear()
phone._state.update(seen=None, aseen=None)
phone.check_new()
check("first look at the alerts: only remembered", not sent, len(sent))
FEED["alerts"].append({"id": "look|10.0.0.9", "kind": "lookalike", "level": "serious", "device": "10.0.0.9",
                       "site": "paypa1.example", "why": "like paypal.com", "first": now, "last": now})
phone.check_new()
check("a new serious alert: a push only to the phone that asked for serious ones", len(sent) == 1, len(sent))
sent.clear()
run("PUT", "/api/phone/alerts", {"level": "off"}, H2)
FEED["alerts"].append({"id": "sec|10.0.0.5|bad.example", "kind": "security", "level": "critical", "device": "10.0.0.5",
                       "site": "bad.example", "category": "malware", "first": now, "last": now})
phone.check_new()
check("...a phone with alerts off is not told", not sent, len(sent))
run("PUT", "/api/phone/alerts", {"level": "warning"}, H2)

st, r, _ = run("POST", "/api/phone/act", {"id": "big|10.0.0.8", "action": "quarantine"}, H2)
check("Quarantine needs the group devices wait in first", st == 409, (st, r))
quarantine._save({**quarantine.load(), "group": "Office"})
st, r, _ = run("GET", "/api/phone/requests", None, H2)
big = next(a for a in r["alerts"] if a["id"] == "big|10.0.0.8")
check("...then offered for a device's alert", big["actions"] == ["quarantine", "block", "handled"], big)
st, r, _ = run("POST", "/api/phone/act", {"id": "big|10.0.0.8", "action": "quarantine"}, H2)
check("Quarantine from the phone: the device waits in that group", st == 200 and "Office" in r.get("done", "")
      and quarantine.held().get("10.0.0.8") == "" and quarantine.assign() == {"10.0.0.8": "Office"}, (r, quarantine.load()))
check("...with quarantining new devices still off", quarantine.load()["enabled"] is False)
st, r, _ = run("POST", "/api/phone/act", {"id": "look|10.0.0.9", "action": "block"}, H2)
cfg, _ = policy._read()
check("Block site: on every group's Always block list", st == 200 and all("paypa1.example" in g.get("deny", []) for g in cfg["group"]),
      (r, cfg))
st, r, _ = run("POST", "/api/phone/act", {"id": "look|10.0.0.9", "action": "block"}, H2)
check("...once", st == 200 and "already" in r.get("done", ""), r)
st, r, _ = run("POST", "/api/phone/act", {"id": "sec|10.0.0.9|phish.example", "action": "handled"}, H2)
check("Handled: off every screen", st == 200 and "sec|10.0.0.9|phish.example" in wall.load()["handled"], r)
st, r, _ = run("POST", "/api/phone/act", {"id": "svc|wsa-dns", "action": "handled"}, H2)
check("...not a problem with the box", st == 422, st)
st, r, _ = run("POST", "/api/phone/act", {"id": "gone|1", "action": "block"}, H2)
check("...nor an alert that is gone", st == 404, st)
quarantine.let_in(quarantine.LetIn(ip="10.0.0.8"), user="admin")
check("Let in (Devices page) ends it", quarantine.held() == {} and quarantine.assign() == {}, quarantine.load())

# through the away port: the actions go the same way as the answers
phone.write_view()
st, r, _ = run("GET", "/api/phone/requests", None, {**H2, "Origin": OFFICE}, app=away.app)
check("away: the alerts too", st == 200 and any(a["id"] == "look|10.0.0.9" for a in r.get("alerts", [])), r.get("alerts"))
st, r, _ = run("POST", "/api/phone/act", {"id": "look|10.0.0.9", "action": "handled"}, {**H2, "Origin": OFFICE}, app=away.app)
check("...an action is left for the main process", st == 200 and r == {"queued": True}, r)
check("...which carries it out", phone.drain() == 1 and "look|10.0.0.9" in wall.load()["handled"], phone._errors)
users_role = auth.role_of
auth.role_of = phone.role_of = lambda u: "viewer"
st, r, _ = run("POST", "/api/phone/act", {"id": "big|10.0.0.8", "action": "handled"}, H2)
check("a viewer's phone answers requests but takes no action on alerts", st == 403, st)
auth.role_of = phone.role_of = users_role

# ---- removing a lost phone
st, r, _ = run("GET", "/api/phone/phones")
check("Settings lists the phones", st == 200 and sorted(x["name"] for x in r["phones"]) == ["Pixel 8", "Second"] and r["away"] is True, r)
st, _, _ = run("DELETE", f"/api/phone/phones/{me['id']}")
st2, _, _ = run("GET", "/api/phone/me", None, H)
check("a removed phone's key stops working", st == 200 and st2 == 401, (st, st2))
with open(os.path.join(tmp, "logs", "admin.jsonl")) as f:
    acts = [json.loads(x).get("action") for x in f]
check("the admin log has it", "phone-added" in acts and "phone-removed" in acts and "phone-away-on" in acts, acts)

print("phone checks:", "all passed" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
