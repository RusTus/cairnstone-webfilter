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
    for name, rows in (("dns.jsonl", dns), ("flows.jsonl", flows)):
        rows.sort(key=lambda r: r["t"])
        with open(os.path.join(out, name), "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")
    print(f"{len(dns)} lookups, {len(flows)} connection events in {out}")


if __name__ == "__main__":
    main()
