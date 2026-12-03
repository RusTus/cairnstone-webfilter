#!/usr/bin/env python3
"""Write realistic-looking sample logs (dns.jsonl, flows.jsonl) for UI work and screenshots.

Made-up devices (192.0.2.x documentation addresses) and well-known public sites only.
Usage: sample_logs.py OUT_DIR [HOURS]
"""
import json
import os
import random
import sys
import time

SITES = ["www.google.com", "outlook.office365.com", "teams.microsoft.com", "github.com", "www.youtube.com",
         "slack.com", "www.wikipedia.org", "zoom.us", "drive.google.com", "www.linkedin.com", "debian.org",
         "cdn.jsdelivr.net", "update.microsoft.com", "www.amazon.com", "weather.com", "www.bbc.co.uk"]
BLOCKED = [("casino.example", "gambling"), ("bet-fast.example", "gambling"), ("free-movies.example", "warez"),
           ("login-verify.example", "phishing"), ("coin-miner.example", "cryptojacking"),
           ("dns.google", "doh"), ("vpn-unlimited.example", "vpn"), ("arcade-games.example", "games")]
CLIENTS = [f"192.0.2.{n}" for n in (10, 11, 12, 15, 21, 22, 30, 44, 51, 60)]


def main() -> None:
    out = sys.argv[1]
    hours = int(sys.argv[2]) if len(sys.argv) > 2 else 24
    os.makedirs(out, exist_ok=True)
    rnd = random.Random(7)
    now = int(time.time())
    dns, flows = [], []
    for _ in range(hours * 400):
        t = now - rnd.randint(0, hours * 3600)
        c = rnd.choice(CLIENTS[:7] if rnd.random() < .8 else CLIENTS)
        if rnd.random() < .06:
            site, cat = rnd.choice(BLOCKED)
            dns.append({"t": t, "client": c, "server": "192.0.2.1", "group": "Everyone", "name": site,
                        "type": "A", "action": "block", "category": cat, "answers": ["198.51.100.20"]})
            if rnd.random() < .5:
                flows.append({"t": t + 1, "client": c, "server": "203.0.113.9", "port": 443, "proto": "tls",
                              "sni": site, "alpn": ["h2"], "ech": False, "group": "Everyone",
                              "action": "block", "category": cat})
            continue
        site = rnd.choice(SITES)
        dns.append({"t": t, "client": c, "server": "192.0.2.1", "group": "Everyone", "name": site, "type": "A",
                    "action": "pass", "category": None, "answers": ["203.0.113.5"]})
        if rnd.random() < .5:
            flows.append({"t": t + 1, "client": c, "server": "203.0.113.5", "port": 443, "proto": "tls",
                          "sni": site, "alpn": ["h2"], "ech": False, "group": "Everyone", "action": "allow",
                          "category": None})
            secs = rnd.randint(1, 1800)
            big = 8 if "youtube" in site or "drive" in site or "update" in site else 1
            flows.append({"t": t + secs, "client": c, "server": "203.0.113.5", "port": 443, "proto": "tls",
                          "sni": site, "group": "Everyone", "action": "end",
                          "bytes_up": rnd.randint(2_000, 400_000), "bytes_down": rnd.randint(20_000, 2_500_000) * big,
                          "secs": secs})
    # searches seen with HTTPS inspection (a few made-up ones; two match a worrying topic)
    for i, (c, site, q) in enumerate([
            ("192.0.2.10", "www.google.com", "volcano facts for kids"), ("192.0.2.11", "www.bing.com", "fractions worksheet"),
            ("192.0.2.10", "www.youtube.com", "how to draw a dragon"), ("192.0.2.12", "www.google.com", "weather tomorrow"),
            ("192.0.2.15", "www.google.com", "buy weed online"), ("192.0.2.11", "duckduckgo.com", "minecraft seeds"),
            ("192.0.2.21", "www.google.com", "i hate my life"), ("192.0.2.12", "www.google.com", "weather tomorrow")]):
        flows.append({"t": now - 300 - i * 1700, "client": c, "server": "203.0.113.5", "port": 443, "proto": "https",
                      "sni": site, "path": "/search", "group": "Everyone", "action": "allow", "category": None,
                      "search": q, "engine": site.split(".")[-2]})
    # apps: BitTorrent recognised by its greeting (and one connection by port only), Teams by site name
    for i in range(12):
        c = "192.0.2.30" if i % 3 else "192.0.2.44"
        flows.append({"t": now - 600 - i * 900, "client": c, "server": "198.51.100.77", "port": 6881 + i % 4,
                      "proto": "tcp", "group": "Everyone", "action": "allow", "category": None,
                      "app": "bittorrent", "how": "greeting"})
    flows.append({"t": now - 700, "client": "192.0.2.51", "server": "198.51.100.78", "port": 6889, "proto": "udp",
                  "group": "Everyone", "action": "allow", "category": None, "app": "bittorrent", "how": "port"})
    for i in range(5):
        flows.append({"t": now - 800 - i * 600, "client": "192.0.2.30", "server": "52.112.0.10", "port": 443,
                      "proto": "tls", "sni": "teams.microsoft.com", "alpn": ["h2"], "ech": False, "group": "Everyone",
                      "action": "allow", "category": None, "app": "teams", "how": "name"})
    # download rules (inspected HTTPS): a program caught in audit mode, a password-protected zip blocked
    flows.append({"t": now - 500, "client": "192.0.2.21", "server": "203.0.113.90", "port": 443, "proto": "https",
                  "sni": "cdn.free-tools-example.net", "group": "Everyone", "action": "audit",
                  "category": "dl:programs", "file": "PDF-Viewer-Setup.exe"})
    flows.append({"t": now - 450, "client": "192.0.2.21", "server": "203.0.113.91", "port": 443, "proto": "https",
                  "sni": "invoice-example.top", "group": "Everyone", "action": "block",
                  "category": "dl:encrypted", "file": "Invoice_0412.zip"})
    # threat detection examples: data hidden in DNS, regular check-ins, a look-alike name, a big upload, first Tor use
    for i in range(160):
        label = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(44))
        dns.append({"t": now - 3000 + i * 10, "client": "192.0.2.60", "server": "192.0.2.1", "group": "Everyone",
                    "name": f"{label}.t.tunnel-example.net", "type": "TXT", "action": "pass", "category": None,
                    "answers": []})
    for i in range(min(hours, 12) * 12):
        flows.append({"t": now - 120 - i * 300, "client": "192.0.2.44", "server": "198.51.100.66", "port": 443,
                      "proto": "tls", "sni": "cdn-sync.checkin-example.org", "alpn": ["http/1.1"], "ech": False,
                      "group": "Everyone", "action": "allow", "category": None})
    dns.append({"t": now - 900, "client": "192.0.2.12", "server": "192.0.2.1", "group": "Everyone",
                "name": "xn--pple-43d.com", "type": "A", "action": "pass", "category": None, "answers": ["203.0.113.66"]})
    flows.append({"t": now - 1800, "client": "192.0.2.15", "server": "203.0.113.70", "port": 443, "proto": "tls",
                  "sni": "files.share-example.org", "group": "Everyone", "action": "end", "bytes_up": 2_400_000_000,
                  "bytes_down": 3_000_000, "secs": 1500})
    dns.append({"t": now - 400, "client": "192.0.2.22", "server": "192.0.2.1", "group": "Everyone",
                "name": "www.torproject.org", "type": "A", "action": "pass", "category": None,
                "answers": ["203.0.113.80"], "app": "tor"})
    for name, rows in (("dns.jsonl", dns), ("flows.jsonl", flows)):
        rows.sort(key=lambda r: r["t"])
        with open(os.path.join(out, name), "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
    print(f"{len(dns)} lookups, {len(flows)} connection events in {out}")


if __name__ == "__main__":
    main()
