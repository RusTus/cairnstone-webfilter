#!/usr/bin/env python3
"""Lookups through a DNS server that looks up for others (via.py): credited to the device that connected to the name
(or, less surely, to an answered address) within 30 seconds; never past the registrable domain (Public Suffix List);
"PC unknown" when nobody matches. In-process, no server. Usage: test_via.py"""
import os
import sys
import tempfile

tmp = tempfile.mkdtemp()
psl = os.path.join(tmp, "psl.dat")
with open(psl, "w") as f:   # a small Public Suffix List: plain, wildcard, exception and private rules
    f.write("// test list\ncom\nnet\nuk\nco.uk\n*.ck\n!www.ck\ncloudns.net\n")
os.environ.update(WSA_PSL=psl, WSA_DETECT_CONF=os.path.join(tmp, "detect.json"), WSA_STATE_DIR=tmp, WSA_LOG_DIR=tmp)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wsaweb import detect, psl as P, via  # noqa: E402
from wsaweb.activity import Event, parse_line  # noqa: E402
from wsaweb.wall import note_via  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


# ---- the registrable domain ----
for name, want in (("www.example.co.uk", "example.co.uk"), ("co.uk", "co.uk"), ("a.b.example.com", "example.com"),
                   ("x.someone.cloudns.net", "someone.cloudns.net"), ("foo.bar.ck", "foo.bar.ck"),
                   ("a.www.ck", "www.ck"), ("host.example.unknowntld", "example.unknowntld"), ("Example.COM.", "example.com")):
    check(f"registrable({name}) = {want}", P.registrable(name) == want, P.registrable(name))

DC, NAS, PC1, PC2, PC3 = "192.0.2.10", "192.0.2.11", "192.0.2.21", "192.0.2.22", "192.0.2.23"
RS = frozenset({DC, NAS})


def dns(t, client, name, answers=(), category=None, app=None):
    return Event(t, "dns", client, name, "pass", category, "Everyone", "198.51.100.53", "A", app=app,
                 answers=tuple(answers) or None)


def conn(t, client, site, server="203.0.113.9", app=None):
    return Event(t, "conn", client, site, "allow", None, "Everyone", server, "tls", app=app)


ev = [
    dns(1000, DC, "files.example.com", ["203.0.113.5"]),
    conn(1003, PC1, "files.example.com", "203.0.113.5"),            # by name, 3 s after
    conn(1004, DC, "files.example.com", "203.0.113.5"),             # the resolver itself: never credited
    dns(2000, DC, "cdn.example.net", ["203.0.113.6"]),
    conn(2010, PC2, "other.example.org", "203.0.113.6"),            # only the address: likely
    dns(3000, DC, "a.someone.cloudns.net"),
    conn(3005, PC3, "else.cloudns.net"),                            # a shared ending: never a match
    conn(3006, PC3, "someone.cloudns.net"),                         # the parent, within the registrable domain
    dns(4000, DC, "nothing.example.com"),
    conn(4100, PC1, "nothing.example.com"),                         # too late (100 s)
    dns(5000, DC, "img.example.co.uk"),
    conn(5001, PC2, "co.uk"),                                       # a public suffix is never a parent
    conn(5002, PC1, "static.img.example.co.uk"),                    # a child of the name
    dns(6000, PC1, "own.example.com"),                              # a PC's own lookup: as it is
]
by_reg, by_ip = via.index(ev, RS)
m = {e.site: via.matches(e, by_reg, by_ip) for e in ev if e.kind == "dns" and e.client in RS}
check("matched by name, with the gap", m["files.example.com"] == [(PC1, "name", 3)], m["files.example.com"])
check("only by an answered address: likely", m["cdn.example.net"] == [(PC2, "ip", 10)], m["cdn.example.net"])
check("never past the registrable domain (cloudns.net is shared); a parent within it matches",
      m["a.someone.cloudns.net"] == [(PC3, "name", 6)], m["a.someone.cloudns.net"])
check("a connection 100 s later is not this lookup", m["nothing.example.com"] == [], m["nothing.example.com"])
check("a public suffix is never a parent; a child name matches", m["img.example.co.uk"] == [(PC1, "name", 2)],
      m["img.example.co.uk"])

out = via.credit(ev, RS)
d = [e for e in out if e.kind == "dns"]
check("credited lookups become the device's, via the resolver",
      [(e.client, e.site, e.via, e.match) for e in d][:3] == [(PC1, "files.example.com", DC, "name"),
                                                              (PC2, "cdn.example.net", DC, "ip"),
                                                              (PC3, "a.someone.cloudns.net", DC, "name")], d[:3])
u = [e for e in d if e.site == "nothing.example.com"][0]
check("nobody matched: still the resolver's, marked unknown", u.client == DC and u.via == DC and u.match == "unknown", u)
own = [e for e in d if e.site == "own.example.com"][0]
check("a PC's own lookup is left as it is", own.client == PC1 and own.via is None, own)
check("no resolvers listed: nothing changes", via.credit(ev, frozenset()) == ev)
check("other events are kept", sum(e.kind == "conn" for e in out) == sum(e.kind == "conn" for e in ev))

# several devices connect after one lookup: each is credited (at most 5), name matches first
many = [dns(100, DC, "app.example.com", ["203.0.113.7"])] + [conn(101 + i, f"192.0.2.{30 + i}", "app.example.com") for i in range(7)] \
    + [conn(102, "192.0.2.50", "x.example.org", "203.0.113.7")]
cr = [e for e in via.credit(many, RS) if e.kind == "dns"]
check("several devices: at most 5 credited, nearest name matches first",
      len(cr) == 5 and [e.client for e in cr] == [f"192.0.2.{30 + i}" for i in range(5)], [(e.client, e.match) for e in cr])

# ---- the threat checks see the PC, not the domain controller ----
tun = [dns(NOWT := 100_000 + i, DC, f"{'q' * 30}{i:04d}x7z.tunnel.example.com") for i in range(160)]
tun += [conn(100_000 + i + 1, PC1, f"{'q' * 30}{i:04d}x7z.tunnel.example.com") for i in range(160)]
SET = {"domains": [], "ignore": [], "upload_gb": 1, "resolvers": [DC]}
al = detect.detections(via.credit(tun, frozenset({DC})), 100_200, lambda n: False, {}, lambda *a: 1, SET)
t = [a for a in al if a["kind"] == "dns_tunnel"]
check("data hidden in DNS through the DC: the PC's alert, via the DC, by name",
      len(t) == 1 and t[0]["device"] == PC1 and t[0]["via"] == DC and t[0]["match"] == "name" and t[0]["gap"] == 1, t)
al = detect.detections(via.credit(tun[:160], frozenset({DC})), 100_200, lambda n: False, {}, lambda *a: 1, SET)
t = [a for a in al if a["kind"] == "dns_tunnel"]
check("...with nothing sent after it: the DC's, PC unknown", len(t) == 1 and t[0]["device"] == DC
      and t[0]["match"] == "unknown", t)
# the DC looking up personal sites for nobody known is not the server browsing
br = [dns(200_000 + i, DC, f"site{i}.example.com", category="games") for i in range(3)]
al = detect.detections(via.credit(br, frozenset({DC})), 200_100, lambda n: False, {}, lambda *a: 1, SET,
                       role_of=lambda ip: "server" if ip == DC else None)
check("a resolver's lookups for others are not 'a server browsing'", not [a for a in al if a["kind"] == "server_browse"], al)

# ---- the wall row's evidence: the surest match, then the smallest gap ----
a: dict = {}
for e in (Event(1, "dns", PC1, "x", "pass", None, None, None, None, via=DC, match="ip", gap=4),
          Event(2, "dns", PC1, "x", "pass", None, None, None, None, via=DC, match="name", gap=9),
          Event(3, "dns", PC1, "x", "pass", None, None, None, None, via=DC, match="name", gap=-2)):
    note_via(a, e)
check("the evidence: by name over by address, the nearest gap", a == {"via": DC, "match": "name", "gap": 2}, a)

# ---- answers are kept only for listed resolvers' lookups ----
with open(os.environ["WSA_DETECT_CONF"], "w") as f:
    f.write('{"resolvers": ["%s"]}' % DC)
detect._rs["at"] = 0
line = '{"t": 5, "client": "%s", "name": "a.example.com", "action": "pass", "type": "A", "answers": ["cname.example.net", "203.0.113.5"]}'
check("a resolver's lookup keeps the addresses answered", parse_line("dns", line % DC).answers == ("203.0.113.5",))
check("...a PC's does not", parse_line("dns", line % PC1).answers is None)

# ---- suggestions ----
sev = [Event(1, "dns", NAS, f"n{i}.example.com", "pass", None, None, f"198.51.100.{i}", "A") for i in range(12)]
sev += [Event(1, "dns", PC2, f"n{i}.example.com", "pass", None, None, "198.51.100.1", "A") for i in range(50)]
sg = via.suggest(sev, {DC}, {DC: "DC1", "192.0.2.12": "DC2"}, ["192.0.2.13"])
check("suggested: domain controllers, the box's own DNS server, a device asking many DNS servers; not one listed",
      [x["ip"] for x in sg] == [NAS, "192.0.2.12", "192.0.2.13"] and "DC2" in sg[1]["why"], sg)

# ---- intrusion alerts on a resolver's lookup ----
import json as _json  # noqa: E402
from wsaweb import ids  # noqa: E402
eve = {"timestamp": "2026-12-13T08:00:00.000000+0000", "event_type": "alert", "src_ip": DC, "src_port": 53001,
       "dest_ip": "198.51.100.53", "dest_port": 53, "proto": "UDP", "app_proto": "dns",
       "alert": {"signature_id": 2027757, "signature": "ET DNS Query for .to TLD", "category": "Potentially Bad Traffic",
                 "severity": 2, "action": "allowed"},
       "dns": {"query": [{"type": "query", "rrname": "files.example.to", "rrtype": "A"}]}}
a = ids._parse(_json.dumps(eve).encode())
check("the name looked up is read from the alert (dns.query)", a["qname"] == "files.example.to", a)
eve3 = dict(eve, dns={"queries": [{"rrname": "x.example.to"}]})
check("...and from the newer layout (dns.queries)", ids._parse(_json.dumps(eve3).encode())["qname"] == "x.example.to")
T = a["t"]
iev = [dns(T, DC, "files.example.to", ["203.0.113.40"]), conn(T + 4, PC2, "files.example.to", "203.0.113.40"),
       dns(T + 100, DC, "only.example.to"), conn(T + 101, PC3, "203.0.113.41", "203.0.113.41")]
br, bi = via.index(iev, RS)
asked = {DC: sorted((e.t, e.site, e.answers) for e in iev if e.kind == "dns")}
via._ids_state = lambda rs: (br, bi, asked)
cr = ids.credit(a, DC, "198.51.100.53", RS)
check("an intrusion alert on the DC's lookup: credited to the PC, by name", cr == [(PC2, DC, "name", 4)], cr)
import ipaddress as _ia  # noqa: E402
NETS = [_ia.ip_network("192.0.2.0/24")]
check("an inside device asking the DC itself (or the DC's answer to it): that device, directly",
      ids.credit(dict(a, dest_ip=DC), DC, NAS + "9", RS, NETS) == [(NAS + "9", DC, "direct", 0)])
check("...the DC asking another listed server: matched as usual", ids.credit(a, DC, NAS, RS, NETS) == [(PC2, DC, "name", 4)])
check("...a PC's own alert is left as it is", ids.credit(dict(a, app="dns"), PC1, "x", RS) == [(PC1, None, None, 0)])
check("...not a DNS alert: as it is", ids.credit(dict(a, app="sip"), DC, "x", RS) == [(DC, None, None, 0)])
b = dict(a, t=T + 100, qname=None)
cr = ids.credit(b, DC, "198.51.100.53", RS)
check("no name in the alert: the DC's one lookup at that moment; nobody connected: PC unknown",
      cr == [(DC, DC, "unknown", 0)], cr)
m, q = via.for_alert(DC, None, T + 100, RS)
check("...the name is still found from the activity log", q == "only.example.to", q)

print("all via checks passed" if not fails else f"{fails} via check(s) failed")
sys.exit(1 if fails else 0)
