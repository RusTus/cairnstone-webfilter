#!/usr/bin/env python3
"""Apps: the list, "what would this break?" from the sample logs, saving app rules in a group, protected apps.
Against a running dev server with sample logs (see tests/test_webui.sh). Usage: test_apps.py URL APPS_LOCAL
The sample logs hold BitTorrent greetings from 192.0.2.30 and 192.0.2.44, one BitTorrent connection matched by
port only (192.0.2.51), and Teams by site name from 192.0.2.30."""
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb.activity import Event, parse_line  # noqa: E402
from wsaweb.alerts import describe  # noqa: E402
from wsaweb.wall import alerts  # noqa: E402

base, local = sys.argv[1], sys.argv[2]
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                 urllib.request.ProxyHandler({}))
fails = 0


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


e = parse_line("conn", json.dumps({"t": 5, "client": "192.0.2.9", "port": 6881, "proto": "tcp", "action": "block",
                                   "category": "app:bittorrent", "app": "bittorrent", "how": "greeting"}))
check("log line keeps app and how", e is not None and e.app == "bittorrent" and e.how == "greeting")

# the remote-control alert (AnyDesk, ScreenConnect...), without the server
class FakeIdent:
    sense = {}
    def admin_name(self, ip): return "FRONT-DESK" if ip == "192.0.2.9" else None
    def auto_name(self, ip): return None


def ev(t, app, action="allow", how="name"):
    return Event(t, "dns", "192.0.2.9", "relay.anydesk.com", action, None, "Everyone", None, "A", app=app, how=how)


a = [x for x in alerts([ev(900, "anydesk"), ev(950, "anydesk"), ev(960, "steam")], 1000, FakeIdent(), {}, 0, {})
     if x["kind"] == "remote"]
check("one remote-control alert per device and app, not for ordinary apps",
      len(a) == 1 and a[0]["app"] == "anydesk" and a[0]["count"] == 2 and a[0]["level"] == "serious", a)
check("alert text", a and describe(a[0]).startswith("Remote-control program AnyDesk in use: FRONT-DESK"),
      a and describe(a[0]))
b = [x for x in alerts([ev(900, "anydesk", "audit")], 1000, FakeIdent(), {}, 0, {}) if x["kind"] == "remote"]
check("audit mode says would be blocked", b and "audit mode" in describe(b[0]), b and describe(b[0]))
q = [x for x in alerts([ev(99_000, "anydesk")], 100_000, FakeIdent(), {"remote|192.0.2.9|anydesk": 90_000}, 0, {})
     if x["kind"] == "remote"]
check("handled: quiet for a day even while it keeps talking", not q, q)
off = alerts([ev(900, "anydesk")], 1000, FakeIdent(), {}, 0, {}, levels={"remote_tool": "off"})
check("level off: no remote alert", not [x for x in off if x["kind"] == "remote"])

# the organisation's own IT tool (ticked in Policy > Remote access): quiet while allowed or monitored, still raised
# where a group warns about or blocks it; other programs keep the configured level; the events themselves are untouched
def tv(t, action="allow"):
    return Event(t, "dns", "192.0.2.9", "router1.teamviewer.com", action, None, "Everyone", None, "A", app="teamviewer",
                 how="name")


evs = [tv(900), tv(910, "monitor"), ev(920, "anydesk")]
it = alerts(list(evs), 1000, FakeIdent(), {}, 0, {}, levels={"remote_tool": "warning"}, it_tools={"teamviewer"})
rem = {x["app"]: x for x in it if x["kind"] == "remote"}
check("IT tool allowed or monitored: no remote alert", "teamviewer" not in rem, rem)
check("unapproved program still alerts at the configured level", rem.get("anydesk", {}).get("level") == "warning", rem)
check("the events themselves are kept (timeline)", len(evs) == 3 and evs[0].app == "teamviewer")
for act in ("warn", "block", "audit"):
    w = [x for x in alerts([tv(900, act)], 1000, FakeIdent(), {}, 0, {}, it_tools={"teamviewer"}) if x["kind"] == "remote"]
    check(f"IT tool where a group sets it to {act}: still alerts", w and w[0]["level"] == "serious", w)
un = [x for x in alerts([tv(900)], 1000, FakeIdent(), {}, 0, {}) if x["kind"] == "remote"]
check("not ticked: TeamViewer alerts as before", un and un[0]["app"] == "teamviewer", un)

call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
call("POST", "/api/history/refresh")

st, a = call("GET", "/api/apps")
ids = {x["id"]: x for x in a.get("apps", [])}
check("app list", st == 200 and "bittorrent" in ids and "teams" in ids, st)
check("kinds named", a.get("kinds", {}).get("file_sharing"), a.get("kinds"))
check("Teams protected", ids.get("teams", {}).get("protected") is True)
check("BitTorrent not protected, has a greeting and ports",
      not ids["bittorrent"]["protected"] and ids["bittorrent"]["detect"] and ids["bittorrent"]["ports"])

check("AnyDesk and ScreenConnect marked as often abused", ids["anydesk"]["abused"] and ids["screenconnect"]["abused"]
      and not ids["bittorrent"]["abused"] and not ids["teams"]["abused"])
st, sn = call("GET", "/api/apps/seen?days=7")
check("seen this week per app", st == 200 and sn["apps"].get("bittorrent") == {"connections": 12, "devices": 2, "port_only": 1},
      sn)

st, sd = call("GET", "/api/apps/seen/devices?app=bittorrent&days=7")
check("the devices behind Seen on N devices (not the port-only one), most used first",
      st == 200 and len(sd["devices"]) == 2 and sd["devices"][0]["connections"] >= sd["devices"][1]["connections"]
      and sum(d["connections"] for d in sd["devices"]) == 12 and all(d["last"] for d in sd["devices"]), sd)
check("...unknown app refused", call("GET", "/api/apps/seen/devices?app=nope")[0] == 404)
st, p = call("GET", "/api/apps/preview?app=bittorrent&group=Everyone&days=7")
check("preview", st == 200, (st, p))
check("preview counts greetings, not the port-only one", p.get("connections") == 12 and p.get("devices") == 2, p)
check("preview names how", p.get("by_how") == {"greeting": 12}, p.get("by_how"))
check("preview: port-only shown apart", p.get("port_only") == {"connections": 1, "devices": 1}, p.get("port_only"))
check("preview: protected apps the same devices use",
      [x["app"] for x in p.get("protected_also", [])] == ["teams"], p.get("protected_also"))
st, p = call("GET", "/api/apps/preview?app=bittorrent&group=Everyone&ports=true")
check("preview with port match", p.get("connections") == 13 and p.get("devices") == 3, p)
st, p = call("GET", "/api/apps/preview?app=bittorrent&group=Nobody")
check("preview for another group sees nothing", st == 200 and p.get("connections") == 0, p)
check("unknown app", call("GET", "/api/apps/preview?app=nope")[0] == 404)

st, pol = call("GET", "/api/policy")
g = pol["groups"][0]
g["block_categories"] = g["block_categories"] + ["app:bittorrent", "app:bittorrent:ports"]
st, r = call("PUT", "/api/policy", {"version": pol["version"], "groups": pol["groups"]})
check("policy saves app rules", st == 200, r)
st, pol = call("GET", "/api/policy")
check("app rules kept", {"app:bittorrent", "app:bittorrent:ports"} <= set(pol["groups"][0]["block_categories"]))
g = pol["groups"][0]
bad = dict(g, block_categories=g["block_categories"] + ["app:mega:ports"])  # MEGA has no port match
st, r = call("PUT", "/api/policy", {"version": pol["version"], "groups": [bad] + pol["groups"][1:]})
check("port rule for an app without ports refused", st == 422, (st, r))
g["app_except"] = ["screenconnect=https://OurMSP.screenconnect.com/Host", "vnc=203.0.113.0/28", "vnc=198.51.100.9"]
st, r = call("PUT", "/api/policy", {"version": pol["version"], "groups": pol["groups"]})
check("exceptions saved", st == 200, r)
st, pol = call("GET", "/api/policy")
g = pol["groups"][0]
check("exceptions cleaned up", g.get("app_except") == ["screenconnect=ourmsp.screenconnect.com", "vnc=203.0.113.0/28",
                                                       "vnc=198.51.100.9/32"], g.get("app_except"))
for bad in (["nope=example.com"], ["vnc=not a site"]):
    st, r = call("PUT", "/api/policy", {"version": pol["version"], "groups": [dict(g, app_except=bad)] + pol["groups"][1:]})
    check(f"bad exception refused: {bad[0]}", st == 422, (st, r))
st, r = call("PUT", "/api/policy", {"version": pol["version"], "groups": [dict(g, category_actions=["app:bittorrent=monitor",
                                                                                     "dl:programs=warn"])] + pol["groups"][1:]})
check("an app and a download type can have their own action", st == 200, r)
st, pol = call("GET", "/api/policy")
g = pol["groups"][0]
check("...and read back", g.get("category_actions") == ["app:bittorrent=monitor", "dl:programs=warn"], g.get("category_actions"))
g["category_actions"] = []
g["app_except"] = []
g["block_categories"] = [c for c in g["block_categories"] if not c.startswith("app:")]
st, r = call("PUT", "/api/policy", {"version": pol["version"], "groups": pol["groups"]})
check("app rules removed", st == 200, r)

want = [i for i, x in ids.items() if x["protected"] and i != "slack"] + ["ssh"]
st, r = call("PUT", "/api/apps/protected", {"protect": want})
check("protected list saved", st == 200, (st, r))
with open(local) as f:
    d = json.load(f)
check("local file: only the differences", d == {"protect": ["ssh"], "unprotect": ["slack"]}, d)
now = {x["id"]: x["protected"] for x in r.get("apps", [])}
check("answer shows the change", now.get("ssh") is True and now.get("slack") is False)
check("unknown app refused", call("PUT", "/api/apps/protected", {"protect": ["nope"]})[0] == 422)
st, r = call("PUT", "/api/apps/protected", {"protect": [i for i, x in ids.items() if x["protected"]]})
with open(local) as f:
    check("back to the built-in choice", json.load(f) == {"protect": [], "unprotect": []})
st, log = call("GET", "/api/adminlog")
check("change in the admin log", st == 200 and any(x.get("what") == "protected-apps" for x in log.get("rows", [])),
      (st, str(log)[:200]))

# ticking an IT tool (box-wide), as the Policy page does
st, r = call("GET", "/api/apps")
check("nothing ticked as an IT tool at first", st == 200 and r.get("it_tools") == [], r.get("it_tools"))
st, r = call("PUT", "/api/wall/it-tools", {"app": "teamviewer", "on": True})
check("tick TeamViewer as our IT tool", st == 200 and r.get("it_tools") == ["teamviewer"], (st, r))
check("not a remote-control program: refused", call("PUT", "/api/wall/it-tools", {"app": "steam", "on": True})[0] == 422)
check("unknown program: refused", call("PUT", "/api/wall/it-tools", {"app": "nope", "on": True})[0] == 422)
check("the app list shows the tick", call("GET", "/api/apps")[1].get("it_tools") == ["teamviewer"])
st, w = call("GET", "/api/wall/settings")
check("the wall setting names it", st == 200 and w.get("it_tool_names") == ["TeamViewer"], w.get("it_tool_names"))
st, log = call("GET", "/api/adminlog")
check("tick in the admin log", any(x.get("action") == "it-tool" and x.get("app") == "teamviewer" and x.get("on") is True
                                   for x in log.get("rows", [])), str(log)[:300])
st, r = call("PUT", "/api/wall/it-tools", {"app": "teamviewer", "on": False})
check("untick: alerts come back", st == 200 and r.get("it_tools") == [], r)

sys.exit(1 if fails else 0)
