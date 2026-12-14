#!/usr/bin/env python3
"""Assistant checks (see tests/test_assistant.sh). Usage: test_assistant.py URL TMPDIR"""
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request

url, tmp = sys.argv[1], sys.argv[2]
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
fails = 0
KEY = "sk-test-good-key-0123456789abcdefWXYZ"


def call(method, path, body=None):
    req = urllib.request.Request(url + path, method=method, headers={"X-WSA": "1", "Content-Type": "application/json"},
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


def sent(since=0):
    """Requests the stand-in API got (after the first `since`)."""
    try:
        with open(f"{tmp}/api.log") as f:
            return [json.loads(x) for x in f][since:]
    except OSError:
        return []


def ask(q, history=None):
    st, j = call("POST", "/api/assistant/ask", {"question": q, "history": history or []})
    if st != 200:
        return st, j
    for _ in range(100):
        st, j = call("GET", f"/api/assistant/jobs/{j['id']}")
        if j.get("status") != "running":
            return st, j
        time.sleep(0.2)
    return st, j


call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, s = call("GET", "/api/assistant")
check("settings: library installed, off, no key", st == 200 and s["installed"] and not s["enabled"] and not s["has_key"], s)
check("asking while off is refused", call("POST", "/api/assistant/ask", {"question": "hi"})[0] == 409)
check("turning on needs a key", call("PUT", "/api/assistant", {"enabled": True, "model": "test-large"})[0] == 422)
check("a strange key is refused", call("PUT", "/api/assistant", {"enabled": True, "key": "x y", "model": "m"})[0] == 422)
st, r = call("POST", "/api/assistant/models", {"key": "sk-test-bad-key-000000000000"})
check("a refused key is reported", st == 502 and "refused" in r["detail"], r)
st, r = call("POST", "/api/assistant/models", {"key": KEY})
check("models come from the API", st == 200 and [m["id"] for m in r["models"]] == ["test-large", "old-model"], r)
check("the models list was asked with that key over HTTPS (certificate checked)", sent()[-1]["key"] == KEY)

call("PUT", "/api/devices/192.0.2.11", {"name": "Front desk printer"})
st, s = call("PUT", "/api/assistant", {"enabled": True, "key": KEY, "model": "test-large", "effort": "low", "mask": True,
                                          "price_in": 4, "price_out": 20})
check("turned on", st == 200 and s["enabled"] and s["has_key"] and s["key_hint"] == "…WXYZ" and s["mask"], s)
check("the key is never sent back", KEY not in json.dumps(call("GET", "/api/assistant")[1]))
check("settings file is private (0600)", oct(os.stat(f"{tmp}/assistant.json").st_mode & 0o777) == "0o600")

# a question that needs two lookups; names and addresses hidden
n0 = len(sent())
st, j = ask("Which device used the most data today?")
check("answered", st == 200 and j["status"] == "done" and j["answer"], j)
check("two lookups, listed with links", [x["tool"] for x in j["steps"]] == ["list_devices", "device_detail"]
      and j["steps"][0]["link"] == "#/devices" and j["steps"][1]["link"].startswith("#/device?ip=192.0.2."), j["steps"])
check("the lookup shown uses the real address", j["steps"][1]["input"]["device"].startswith("192.0.2."), j["steps"])
check("the answer shows real addresses, not placeholders", "192.0.2." in j["answer"] and "addr-" not in j["answer"], j["answer"])
check("tokens counted", j["usage"]["input"] > 0 and j["usage"]["output"] > 0, j["usage"])
check("a rough cost from the prices typed in", abs(j["cost"] - (j["usage"]["input"] * 4 + j["usage"]["output"] * 20) / 1e6) < 1e-9
      and j["cost"] > 0, (j["cost"], j["usage"]))
_, s2 = call("GET", "/api/assistant")
check("this month's total", s2["month"]["questions"] >= 1 and s2["month"]["cost"] > 0 and s2["price_in"] == 4, s2["month"])
reqs = [x for x in sent(n0) if x["body"]]
blob = json.dumps([x["body"] for x in reqs])
check("three requests to the API", len(reqs) == 3, len(reqs))
check("no local address left the box", "192.0.2." not in blob)
check("no user name left the box", "jsmith" not in blob)
check("no device name left the box", "Front desk printer" not in blob)
check("placeholders were sent instead", "addr-1" in blob)
check("the user came back in the answer", "jsmith" in j["answer"], j["answer"])
b = reqs[0]["body"]
check("request: chosen model and effort, lookups offered, refusal fallback asked for",
      b["model"] == "test-large" and b["output_config"] == {"effort": "low"} and len(b["tools"]) == 9
      and b.get("fallbacks") == "default" and "server-side-fallback" in (reqs[0]["beta"] or ""), b.keys())
check("request: the key header is the organisation's key", reqs[0]["key"] == KEY)
check("the lookup result went back as a tool result", any(
    c.get("type") == "tool_result" for m in reqs[1]["body"]["messages"] if isinstance(m["content"], list) for c in m["content"]))

# a follow-up carries the conversation
n0 = len(sent())
st, j2 = ask("And anything else?", [{"q": "Which device used the most data today?", "a": j["answer"]}])
body = sent(n0)[0]["body"]
check("a follow-up sends the earlier question and answer", st == 200 and len(body["messages"]) == 3
      and body["messages"][0]["content"].startswith("Which device"), body["messages"])
check("...with names hidden there too", "192.0.2." not in json.dumps(body))

# names shown when hiding is off
call("PUT", "/api/assistant", {"enabled": True, "model": "test-large", "effort": "low", "mask": False})
n0 = len(sent())
ask("Which device used the most data today?")
check("with hiding off, addresses are sent", "192.0.2." in json.dumps([x["body"] for x in sent(n0)]))
call("PUT", "/api/assistant", {"enabled": True, "model": "test-large", "effort": "medium", "mask": True})

st, j = ask("Please refuse this")
check("a refusal is reported", j["status"] == "error" and "declined" in (j["error"] or ""), j)
st, j = ask("loop forever")
check("lookups stop at the limit", len(j["steps"]) == 13 and j["steps"][-1].get("error") == "limit reached"
      and j["answer"].startswith("Stopped"), (len(j["steps"]), j.get("answer")))

# a model that does not take the fallback parameter: retried without it
call("PUT", "/api/assistant", {"enabled": True, "model": "old-model", "effort": "", "mask": True})
n0 = len(sent())
st, j = ask("hello")
r = [x["body"] for x in sent(n0)]
check("a model without fallbacks still works", j["status"] == "done" and j["answer"] == "Hello from the stand-in."
      and "fallbacks" in r[0] and "fallbacks" not in r[1] and "output_config" not in r[1], [list(x) for x in r])

# a written summary of one person's day (Usage for a person, The day): from the stretches, names hidden
now = int(time.time())
t0 = now - 3600
_tz = time.localtime(t0).tm_gmtoff
_next = (t0 + _tz) // 86400 * 86400 + 86400 - _tz
t0 = min(t0, _next - 1600)   # the stretches and the day asked for stay on one local day, even just after midnight
with open(f"{tmp}/logs/timeline.jsonl", "a") as f:
    for g in ({"s": t0, "e": t0 + 900, "app": "excel.exe", "title": "jsmith budget.xlsx", "st": "a", "keys": 300},
              {"s": t0 + 900, "e": t0 + 1500, "app": "excel.exe", "st": "i", "kept": True, "moves": 40}):
        f.write(json.dumps({**g, "ip": "192.0.2.10", "pc": "x", "computer": "PC-0042", "user": "EXAMPLE\\jsmith"}) + "\n")
call("PUT", "/api/assistant", {"enabled": True, "model": "test-large", "effort": "medium", "mask": True})
st, j = call("POST", "/api/person/summary", {"person": "EXAMPLE\\jsmith", "day": t0, "reason": "short"})
check("a day summary needs a reason", st == 422, j)
st, j = call("POST", "/api/person/summary", {"person": "EXAMPLE\\nobody", "day": t0, "reason": "their manager asked, ticket 7"})
check("a day with nothing: said so", st == 404, j)
n0 = len(sent())
st, j = call("POST", "/api/person/summary", {"person": "EXAMPLE\\jsmith", "day": t0, "reason": "their manager asked, ticket 7"})
for _ in range(100):
    if st != 200 or j.get("status") != "running":
        break
    time.sleep(0.2)
    st, j = call("GET", f"/api/assistant/jobs/{j['id']}")
body = json.dumps([x["body"] for x in sent(n0)])
check("the summary is written", st == 200 and j["status"] == "done" and j["answer"].startswith("A steady day.") and "Tools: 0" in j["answer"], j)
check("...with the person's name put back", "jsmith" in j["answer"], j["answer"])
check("...sent with the stretches, the name hidden", "excel.exe" in body and "kept awake" in body and "jsmith" not in body
      and "300 keys" in body, body[:600])
log = open(f"{tmp}/logs/admin.jsonl").read()
check("...in the Admin log with the reason", '"day summary"' in log and "ticket 7" in log)

st, s = call("PUT", "/api/assistant", {"enabled": False, "model": "old-model", "forget_key": True})
check("removing the key turns it off", st == 200 and not s["has_key"] and not s["enabled"], s)
log = open(f"{tmp}/logs/admin.jsonl").read()
check("questions are in the admin log, the key is not",
      '"action": "assistant"' in log and '"what": "question"' in log and KEY not in log)
check("someone else's answer cannot be read", call("GET", "/api/assistant/jobs/nope")[0] == 404)
sys.exit(1 if fails else 0)
