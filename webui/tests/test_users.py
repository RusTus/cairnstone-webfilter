#!/usr/bin/env python3
"""Users from domain controller logon reports, against a running dev server (see tests/test_webui.sh).
Usage: test_users.py URL ASSIGN_FILE LOG_DIR"""
import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.request

base = sys.argv[1]
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                     urllib.request.ProxyHandler({}))
plain = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # a domain controller: no session
fails = 0


def call(method, path, body=None, headers=None, op=None, raw=False):
    h = {"X-WSA": "1", "Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(base + path, method=method, headers=h,
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with (op or opener).open(req) as r:
            return r.status, (r.read() if raw else json.load(r))
    except urllib.error.HTTPError as e:
        return e.code, (e.read() if raw else json.load(e))


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


def report(token, events, dc="DC01"):
    return call("POST", "/api/logons", {"dc": dc, "events": events}, {"Authorization": f"Bearer {token}"}, op=plain)


check("setup needs sign-in", call("GET", "/api/users/setup", op=plain)[0] == 401)
call("POST", "/api/auth/login", {"username": "admin", "password": "admin"})
st, setup = call("GET", "/api/users/setup")
check("setup", st == 200 and len(setup["token"]) >= 20 and len(setup["pin"]) == 64 and setup["box"].startswith("http"), setup)
token = setup["token"]

_, devs = call("GET", "/api/devices?hours=168")
ip = devs[0]["ip"]
now = int(time.time())
check("wrong token refused", report("x" * 43, [{"t": now, "user": "jdoe", "domain": "corp", "ip": ip}])[0] == 401)
check("no token refused", call("POST", "/api/logons", {"dc": "DC01", "events": []}, op=plain)[0] == 401)
st, r = report(token, [
    {"t": now - 60, "user": "jdoe", "domain": "corp", "ip": "::ffff:" + ip, "how": "kerberos"},
    {"t": now - 30, "user": "ACCT-PC-07$", "domain": "CORP", "ip": ip, "how": "kerberos"},   # computer account
    {"t": now - 30, "user": "ANONYMOUS LOGON", "domain": "", "ip": ip},
    {"t": now - 30, "user": "someone", "domain": "CORP", "ip": "127.0.0.1"},
    {"t": now - 30, "user": "someone", "domain": "CORP", "ip": "not-an-ip"},
])
check("report: only the real user is used", st == 200 and r["used"] == 1 and r["computers"] == 1, r)
r = report(token, [{"t": now - 50, "user": "acct-pc-09$", "domain": "CORP", "ip": "192.0.2.80", "how": "kerberos"},
                   {"t": now - 50, "user": "bad name$", "domain": "CORP", "ip": "192.0.2.81"}])[1]
check("a computer signing in gives its name", r["computers"] == 1 and r["used"] == 0, r)
_, dev = call("GET", "/api/devices/192.0.2.80")
check("device named from the domain (static address, nothing announced)", dev.get("auto_name") == "ACCT-PC-09", dev)
report(token, [{"t": now - 40, "user": "SALES-PC-02$", "domain": "CORP", "ip": "192.0.2.80", "how": "kerberos"}])
_, dev = call("GET", "/api/devices/192.0.2.80")
check("a renamed computer shows its new name", dev.get("auto_name") == "SALES-PC-02", dev)
check("and its earlier name is kept", [x["name"] for x in dev["domain_pc"]["earlier"]] == ["ACCT-PC-09"]
      and dev["domain_pc"]["name"] == "SALES-PC-02", dev.get("domain_pc"))
check("its domain name counts for policy groups (fresh, no saved name)", dev.get("domain_use") == "yes", dev.get("domain_use"))
check("an older logon does not replace a newer one",
      report(token, [{"t": now - 3600, "user": "older", "domain": "CORP", "ip": ip}])[1]["used"] == 0)
report(token, [{"t": now - 20 * 3600, "user": "stale", "domain": "CORP", "ip": "192.0.2.77"}])

st, u = call("GET", "/api/users")
row = next((x for x in u["users"] if x["ip"] == ip), {})
check("users list", st == 200 and row.get("user") == "jdoe" and row.get("domain") == "CORP" and row.get("current")
      and row.get("dc") == "DC01", row)
old = next((x for x in u["users"] if x["ip"] == "192.0.2.77"), {})
check("a sign-in older than 12 hours is not current", old and not old["current"], old)
check("domain controller listed", [d["name"] for d in u["dcs"]] == ["DC01"] and u["dcs"][0]["ok"], u["dcs"])
check("...on time", u["dcs"][0]["late"] is None and u["dcs"][0]["last_event"], u["dcs"])
report(token, [{"t": int(time.time()) - 1500, "user": "late1", "domain": "corp", "ip": "192.0.2.90"}], dc="DC02")
dc2 = next(d for d in call("GET", "/api/users")[1]["dcs"] if d["name"] == "DC02")
check("a domain controller whose sign-ins arrive late: Late, and why", dc2["ok"] and "25 minutes" in (dc2["late"] or ""), dc2)
report(token, [{"t": int(time.time()) + 3600, "user": "late1", "domain": "corp", "ip": "192.0.2.90"}], dc="DC02")
dc2 = next(d for d in call("GET", "/api/users")[1]["dcs"] if d["name"] == "DC02")
check("...one whose clock is ahead: Late, its clock", "clock is ahead" in (dc2["late"] or ""), dc2)
call("DELETE", "/api/users/dcs/DC02")

_, devs = call("GET", "/api/devices?hours=168")
check("devices list shows the user", next(d for d in devs if d["ip"] == ip).get("user") == "CORP\\jdoe")
_, dev = call("GET", "/api/devices/" + ip)
check("device page shows the user", dev.get("user") == "CORP\\jdoe" and dev["user_logon"]["dc"] == "DC01", dev.get("user"))
_, old_dev = call("GET", "/api/devices/192.0.2.77")
check("no user once it is old", old_dev.get("user") is None)

report(token, [{"t": now, "user": "asmith", "domain": "CORP", "ip": ip}])
_, u = call("GET", "/api/users")
row = next(x for x in u["users"] if x["ip"] == ip)
check("someone else signs in: newest wins, the one before is kept", row["user"] == "asmith"
      and row["before"]["user"] == "jdoe", row)

st, r = call("PUT", "/api/users/ignore", {"ignore": ["svc-*", " asmith ", ""]})
check("service accounts list", st == 200 and r["ignore"] == ["asmith", "svc-*"], r)
_, u = call("GET", "/api/users")
row = next((x for x in u["users"] if x["ip"] == ip), {})
check("the person before a service account comes back", row.get("user") == "jdoe" and row.get("dc") == "DC01", row)
check("the service account is shown under them", [a["user"] for a in row.get("also", [])] == ["asmith"], row)
r = report(token, [{"t": now + 1, "user": "SVC-Backup", "domain": "CORP", "ip": ip, "how": "ntlm"}], dc="DC02")[1]
check("service accounts do not take the device (wildcard, any case)", r["used"] == 0 and r["service"] == 1, r)
check("Azure AD Connect's sync account is a service account",
      report(token, [{"t": now + 1, "user": "MSOL_0123abcd4567", "domain": "CORP", "ip": ip}])[1]["service"] == 1)
_, u = call("GET", "/api/users")
row = next(x for x in u["users"] if x["ip"] == ip)
check("newest service accounts first, with their domain controller", row["user"] == "jdoe"
      and [a["user"] for a in row["also"]][:3] == ["SVC-Backup", "MSOL_0123abcd4567", "asmith"]
      and row["also"][0]["dc"] == "DC02", row)
report(token, [{"t": now + 1, "user": "svc-ldap", "domain": "CORP", "ip": "192.0.2.79"}])
_, u = call("GET", "/api/users")
only = next((x for x in u["users"] if x["ip"] == "192.0.2.79"), {})
check("an address with only a service account is listed as one, without a policy",
      only.get("user") == "svc-ldap" and only.get("service") and not only.get("policy"), only)
_, devs = call("GET", "/api/devices?hours=168")
check("a service account is not the device's user", all(d.get("user") != "CORP\\svc-ldap" for d in devs))
check("a name that only starts like it is taken",
      report(token, [{"t": now + 2, "user": "svcdesk", "domain": "CORP", "ip": "192.0.2.78"}])[1]["used"] == 1)

st, body = call("GET", "/api/users/script", raw=True)
text = body.decode("ascii")
check("script download", st == 200 and "@TOKEN@" not in text and "@PIN@" not in text and "@BOX@" not in text
      and f"$Token = '{token}'" in text and f"$Pin   = '{setup['pin']}'" in text and "\r\n" in text
      and "\n" not in text.replace("\r\n", ""), text[:200])
check("script pins the certificate, never accepts any", "ServerCertificateValidationCallback = [WebFilterPin]::Callback()" in text
      and "new RemoteCertificateValidationCallback(Check)" in text
      and "{ $true }" not in text and "{$true}" not in text)
# Safe on a domain controller (a reporter that could not reach its box once filled a controller's memory):
# the backlog is bounded, records are disposed of, failures back off and are logged, memory is capped, and
# -Install stops and removes every other copy for the same box (including its running process).
check("reporter: reads at most the last 30 minutes, 5000 at a time", "timediff(@SystemTime) <= 1800000]' +" in text
      and "Read-Logons $last 5000" in text and "FilterXPath" not in text, text)
check("reporter: event records disposed of", "$e.Dispose()" in text and "$r.Dispose()" in text)
check("reporter: backs off and logs once per outage", "[Math]::Min(600, 20 * [Math]::Pow(2" in text
      and "Write-Log 1001 Warning" in text and "if ($fails -eq 1)" in text)
check("reporter: stops itself above 512 MB, restarted every 5 minutes, never twice",
      "PrivateMemorySize64 -gt 512MB" in text and "-RepetitionInterval (New-TimeSpan -Minutes 5)" in text
      and "-MultipleInstances IgnoreNew" in text)
check("reporter: group cache pruned", "Clear-GroupCache" in text)
check("reporter: -Install removes other copies for the box, process included",
      "Remove-OtherReporters -All" in text and "Stop-Process -Id $_.ProcessId" in text and "Get-Addrs" in text
      and "throw \"Could not remove the task" in text)
check("reporter: two different names are never the same box (wildcard DNS, one public address)",
      "function Test-SameBox" in text and "if ($ha -eq $hb) { return $true }" in text
      and "Test-SameBox $Box $m.Matches[0].Groups[1].Value" in text and "$mine" not in text)
st, _ = call("GET", "/api/users/script", headers={"Host": "evil.example'; Remove-Item"}, raw=True)
check("strange Host header refused for the script", st == 400, st)

# Policy groups by Active Directory group.
assign_file = sys.argv[2]
report(token, [{"t": now + 2, "user": "kpark", "domain": "CORP", "ip": ip, "groups": ["Domain Users", "Sales-Team"]}])
_, pol = call("GET", "/api/policy")
groups = pol["groups"]
groups.append({**groups[0], "name": "Sales", "subnets": [], "ad_groups": ["sales-team"], "allow": [], "deny": []})
st, r = call("PUT", "/api/policy", {"version": pol["version"], "groups": groups})
check("a policy group with only AD groups", st == 200, r)
_, pol = call("GET", "/api/policy")
check("AD groups saved", pol["groups"][-1].get("ad_groups") == ["sales-team"], pol["groups"][-1])
with open(assign_file) as f:
    a = json.load(f)
check("assignment file: the member's address gets the group", a == {ip: "Sales"}, a)
_, u = call("GET", "/api/users")
row = next(x for x in u["users"] if x["ip"] == ip)
check("users list shows the policy and groups", row.get("policy") == "Sales" and "Sales-Team" in row.get("groups", []), row)
report(token, [{"t": now + 3, "user": "kpark", "domain": "CORP", "ip": ip}])  # no groups: the known ones are kept
with open(assign_file) as f:
    check("groups kept when an event has none", json.load(f) == {ip: "Sales"})
report(token, [{"t": now + 4, "user": "lchan", "domain": "CORP", "ip": ip, "groups": ["Domain Users"]}])
with open(assign_file) as f:
    check("a non-member signs in: assignment removed", json.load(f) == {})
bad = [*groups[:-1], {**groups[-1], "ad_groups": ['bad "name']}]
st, r = call("PUT", "/api/policy", {"version": pol["version"], "groups": bad})
check("strange AD group name refused", st == 422, (st, r))
nowho = [*groups[:-1], {**groups[-1], "ad_groups": []}]
check("a group needs devices or AD groups", call("PUT", "/api/policy", {"version": pol["version"], "groups": nowho})[0] == 422)
call("PUT", "/api/policy", {"version": pol["version"], "groups": pol["groups"][:-1]})

# Servers: many people sign in through them (mail, remote desktop); none of them becomes "the" person there
now = int(time.time())
report(token, [{"t": now - 40, "user": "mailuser1", "domain": "CORP", "ip": "192.0.2.120"},
               {"t": now - 30, "user": "mailuser2", "domain": "CORP", "ip": "192.0.2.120"},
               {"t": now - 30, "user": "MAILSRV2$", "domain": "CORP", "ip": "192.0.2.121", "how": "kerberos"},
               {"t": now - 20, "user": "mailuser4", "domain": "CORP", "ip": "192.0.2.121"}])
check("a server: everything is refused", call("PUT", "/api/users/servers", {"servers": ["*"]})[0] == 422)
check("a server: every address is refused", call("PUT", "/api/users/servers", {"servers": ["0.0.0.0/0"]})[0] == 422)
check("a server: odd text is refused", call("PUT", "/api/users/servers", {"servers": ["a b"]})[0] == 422)
st, r = call("PUT", "/api/users/servers", {"servers": [" 192.0.2.120 ", "", "192.0.2.120/32", "mailsrv*"]})
check("servers list saved", st == 200 and r["servers"] == ["192.0.2.120", "mailsrv*"], r)


def row(ip_):
    return [x for x in call("GET", "/api/users")[1]["users"] if x["ip"] == ip_]


r = row("192.0.2.120")
check("a server by address: its sign-ins listed there, marked", len(r) == 1 and r[0].get("server") and r[0]["user"] == "mailuser2"
      and [a["user"] for a in r[0]["also"]] == ["mailuser1"], r)
r = row("192.0.2.121")
check("a server by its name in the domain", len(r) == 1 and r[0].get("server") and r[0]["user"] == "mailuser4", r)
report(token, [{"t": now - 10, "user": "mailuser3", "domain": "CORP", "ip": "192.0.2.120"}])
r = row("192.0.2.120")
check("a new sign-in at a server: still the server", len(r) == 1 and r[0].get("server") and r[0]["user"] == "mailuser3"
      and len(r[0]["also"]) == 2, r)
# people: one entry per person, whatever form of the name, at their computer and through servers
report(token, [{"t": now - 8, "user": "mailuser3@example.org", "domain": "CORP", "ip": "192.0.2.121"},
               {"t": now - 7, "user": "mailuser3", "domain": "CORP", "ip": "192.0.2.122"}])
_, pp = call("GET", "/api/users/people")
m3 = [x for x in pp["people"] if x["key"] == "mailuser3"]
check("people: one entry for a person, their computer first, then the servers",
      len(m3) == 1 and [x["kind"] for x in m3[0]["places"]] == ["computer", "server", "server"]
      and sorted(m3[0]["names"]) == ["mailuser3", "mailuser3@example.org"], m3)
keys = [x["key"] for x in pp["people"]]
check("people: A-Z", keys == sorted(keys), keys)
# today's numbers: the domain's own names and QUIC (turned off so browsers use HTTPS) are not sites or blocks
with open(f"{sys.argv[3]}/dns.jsonl", "a") as f:
    for name, action, cat in (("dc1.corp.local", "pass", None), ("www.example.com", "pass", None), ("_ldap._tcp.dc.corp.local", "pass", None),
                              ("1.2.0.192.in-addr.arpa", "pass", None), ("casino.example", "audit", "gambling")):
        f.write(json.dumps({"t": int(time.time()), "client": "192.0.2.122", "server": "192.0.2.1", "group": "Everyone",
                            "name": name, "type": "A", "action": action, "category": cat, "answers": []}) + "\n")
with open(f"{sys.argv[3]}/flows.jsonl", "a") as f:
    f.write(json.dumps({"t": int(time.time()), "client": "192.0.2.122", "server": "198.51.100.9", "port": 443, "proto": "quic",
                        "action": "block", "category": "quic", "group": "Everyone"}) + "\n")
time.sleep(1.2)
st, one = call("GET", "/api/users/people/MailUser3@example.org")
td = one.get("today", {})
check("people: today's numbers leave out the domain's own names and QUIC",
      td.get("lookups") == 5 and td.get("sites") == 2 and td.get("would") == 1 and td.get("blocked") == 0
      and [x[0] for x in td.get("top", [])] == ["example.com"], td)
check("people: one person in detail", st == 200 and one["key"] == "mailuser3" and "today" in one, one)
before = one.get("alerts") or {"count": 0}
check("people: the gambling hit is an alert on their row", before.get("level") == "serious", before)
with open(f"{sys.argv[3]}/dns.jsonl", "a") as f:
    f.write(json.dumps({"t": int(time.time()), "client": "192.0.2.122", "server": "192.0.2.1", "group": "Everyone",
                        "name": "bad.malware.example", "type": "A", "action": "block", "category": "malware", "answers": []}) + "\n")
time.sleep(1.2)
_, pp = call("GET", "/api/users/people")
m3 = next(x for x in pp["people"] if x["key"] == "mailuser3")
check("people: an alert on their computer, on their row", m3.get("alerts") == {"count": before["count"] + 1, "level": "critical",
      "devices": ["192.0.2.122"]}, m3.get("alerts"))
check("people: nobody of that name", call("GET", "/api/users/people/nobody-here")[0] == 404)
_, ev = call("GET", "/api/users")
check("the list comes back", ev["servers"] == ["192.0.2.120", "mailsrv*"], ev["servers"])
call("PUT", "/api/users/servers", {"servers": []})
r = row("192.0.2.120")
check("taken off the list: the newest is the person there again", len(r) == 1 and not r[0].get("server")
      and r[0]["user"] == "mailuser3", r)

call("POST", "/api/users/token")
check("new token: the old one stops working", report(token, [])[0] == 401)
_, setup2 = call("GET", "/api/users/setup")
check("new token works", report(setup2["token"], [])[0] == 200)
check("forget a domain controller", call("DELETE", "/api/users/dcs/DC01")[0] == 200
      and call("DELETE", "/api/users/dcs/DC01")[0] == 404)

# Activity: who was signed in at the device at the time of each event
st, ev = call("GET", "/api/activity/events?who=lchan&limit=5")
check("activity: filter by user", st == 200 and all(x.get("user") == "lchan" for x in ev), ev[:1])
sys.path.insert(0, __import__("os").path.join(__import__("os").path.dirname(__file__), ".."))
from wsaweb.users import who_at  # noqa: E402
binds = {"192.0.2.9": {"user": "bob", "domain": "CORP", "t": 1000, "dc": "DC2",
                       "before": {"user": "amy", "domain": "CORP", "t": 500}}}
svc = {"192.0.2.9": [{"user": "LDAP_AUTH", "t": 990, "dc": "DC3"}]}
check("who: the newest sign-in", who_at("192.0.2.9", 1200, binds, svc)["user"] == "bob")
check("who: before it, the one before", who_at("192.0.2.9", 800, binds, svc) == {"user": "amy", "domain": "CORP", "dc": "DC2"})
check("who: a service account just before is shown", who_at("192.0.2.9", 1200, binds, svc)["also"] == [{"user": "LDAP_AUTH", "dc": "DC3"}])
check("who: not long after", "also" not in who_at("192.0.2.9", 990 + 3600, binds, svc))
check("who: nobody", who_at("192.0.2.10", 1200, binds, svc) == {})
srv = {"192.0.2.30": [{"user": "mailuser2", "t": 1150, "dc": "DC1", "server": True}]}
check("who: a server is nobody in particular, with who signed in through it",
      who_at("192.0.2.30", 1200, binds, srv) == {"at_server": True, "also": [{"user": "mailuser2", "dc": "DC1"}]})
check("who: a domain controller's own address is never a person",
      who_at("192.0.2.9", 1200, binds, svc, {"192.0.2.9": "DC3"}) == {"dc_self": "DC3"})

sys.exit(1 if fails else 0)
