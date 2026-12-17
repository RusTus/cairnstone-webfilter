#!/usr/bin/env python3
"""Stand-in for the filter's local socket in tests (the real filter needs root and netfilter). For `explain`, it
runs the real binary (`wsa-dns --config FILTER explain CLIENT NAME`) when FAKE_DNS_REAL names one; otherwise it
answers with a fixed example. Usage: fake_dns_socket.py SOCKET FILTER"""
import json
import time
import os
import socket
import subprocess
import sys

path, filt = sys.argv[1], sys.argv[2]
real = os.environ.get("FAKE_DNS_REAL", "")
try:
    os.unlink(path)
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(8)


def answer(line: str) -> str:
    parts = line.split()
    if len(parts) == 2 and parts[0] == "explain-all":
        if real:
            r = subprocess.run([real, "--config", filt, "explain-all", parts[1]], capture_output=True, text=True, timeout=30)
            return r.stdout.strip() or json.dumps({"error": r.stderr.strip()})
        return json.dumps({"name": parts[1], "audit": False, "groups": [
            {"group": "Everyone", "kind": "", "verdict": "block", "category": "malware", "audited": False,
             "steps": [{"step": "categories", "entry": "malware-1.example", "category": "malware", "result": "stop"}]}]})
    if len(parts) == 2 and parts[0] == "redirects":
        # (a test site that sends people elsewhere, as the filter would have seen it)
        return json.dumps({"name": parts[1], "to": ["cards.example"] if parts[1].endswith("poker.example") else []})
    if len(parts) == 2 and parts[0] == "needs":
        # (names a test site's pages asked for that were blocked, as the filter would have seen them)
        # (host, how often blocked of 3)
        parts_of = {"poker.example": [("chips-cdn.example", 3)],
                    "landing.example": [("api.helper.example", 3), ("cdn.ok-helper.example", 0)]}
        return json.dumps({"name": parts[1], "parts": [{"host": h, "last": int(time.time()) - 60, "count": 3, "blocked": b}
                                                       for h, b in parts_of.get(".".join(parts[1].split(".")[-2:]), [])]})
    if len(parts) != 3 or parts[0] != "explain":
        return json.dumps({"error": "usage"})
    _, ip, name = parts
    if real:
        r = subprocess.run([real, "--config", filt, "explain", ip, name], capture_output=True, text=True, timeout=30)
        return r.stdout.strip() or json.dumps({"error": r.stderr.strip()})
    return json.dumps({"name": name, "group": "Everyone", "how": "subnet", "by_who": [],
                       "subnets": [{"group": "Everyone", "subnet": "0.0.0.0/0"}], "verdict": "block",
                       "category": "malware", "audit": False, "steps": [
                           {"step": "allow", "entry": None, "result": "pass"},
                           {"step": "deny", "entry": None, "result": "pass"},
                           {"step": "doh", "on": True, "entry": None, "source": None, "result": "pass"},
                           {"step": "categories", "entry": "malware-1.example", "category": "malware",
                            "group_blocks": ["malware"], "result": "stop"}]})


while True:
    conn, _ = srv.accept()
    with conn:
        try:
            line = conn.makefile().readline()
            conn.sendall((answer(line) + "\n").encode())
        except OSError:
            pass
