#!/usr/bin/env python3
"""The wall after a restart: the same figures and intrusion alerts as before it, also soon after the nightly log
rotation (the logs rotated out last, PATH.1, are read on start), and the 24-hour lookups and blocks taken from
stored history (all of the day, not only what is held in memory)."""
import json
import os
import sqlite3
import sys
import tempfile
import time

tmp = tempfile.mkdtemp()
os.environ.update(WSA_STATE_DIR=tmp, WSA_LOG_DIR=tmp, WSA_IDS_EVE=f"{tmp}/eve.json",
                  WSA_HISTORY_DB=f"{tmp}/history.db")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wsaweb import activity, history, ids, wall  # noqa: E402

fails = 0


def check(name, ok, info=""):
    global fails
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f" ({info})"))
    fails += not ok


now = int(time.time())


def dns(t, client, name, action="pass", category=None):
    return json.dumps({"t": t, "client": client, "server": "192.0.2.53", "group": "Everyone", "name": name,
                       "type": "A", "action": action, "category": category, "answers": []}) + "\n"


def alert(t, sid, src):
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(t))
    return json.dumps({"timestamp": ts, "event_type": "alert", "src_ip": src, "src_port": 4444,
                       "dest_ip": "192.0.2.20", "dest_port": 445, "proto": "TCP",
                       "alert": {"signature_id": sid, "signature": f"TEST rule {sid}", "category": "Attempted",
                                 "severity": 1, "action": "allowed"}}) + "\n"


DNS = os.path.join(tmp, "dns.jsonl")
before = [dns(now - 20 * 3600 + i, "192.0.2.5", "www.example.com") for i in range(50)]
before += [dns(now - 10 * 3600 + i, "192.0.2.6", "casino.example", "block", "gambling") for i in range(7)]
after = [dns(now - 600 + i, "192.0.2.7", "news.example") for i in range(5)]
after += [dns(now - 300, "192.0.2.6", "casino.example", "block", "gambling")]
alerts_before = [alert(now - 15 * 3600 + i, 2000 + i, "203.0.113.9") for i in range(4)]
alerts_after = [alert(now - 120, 3000, "203.0.113.10")]

# running all day: the reader sees the logs grow, then the nightly rotation, then more
with open(DNS, "w") as f:
    f.writelines(before)
with open(ids.EVE, "w") as f:
    f.writelines(alerts_before)
running = activity.Store(tmp)
running.refresh()
ids_running = ids._Alerts()
ids_running.refresh()
os.rename(DNS, DNS + ".1")
os.rename(ids.EVE, ids.EVE + ".1")
with open(DNS, "w") as f:
    f.writelines(after)
with open(ids.EVE, "w") as f:
    f.writelines(alerts_after)
running.last = 0
running.refresh()
ids_running.refresh()

# restarted soon after the rotation: a fresh reader
fresh = activity.Store(tmp)
fresh.refresh()
ids_fresh = ids._Alerts()
ids_fresh.refresh()

a = wall.stats(running.snapshot(), now)
b = wall.stats(fresh.snapshot(), now)
for k in ("lookups", "blocks", "devices", "hours", "categories"):
    check(f"after a restart, the wall's {k} are the same as before it", a[k] == b[k], f"{a[k]} != {b[k]}")
check("... and cover the day before the rotation too", b["lookups"] == 63 and b["blocks"] == 8, b)
sa = [(x["sid"], x["t"]) for x in ids_running.refresh()]
sb = [(x["sid"], x["t"]) for x in ids_fresh.refresh()]
check("after a restart, the same intrusion alerts as before it", sa == sb, f"{sa} != {sb}")
check("... including those from before the rotation", len(sb) == 5, sb)

# no rotated log (a first start): only the current one, as before
os.remove(DNS + ".1")
only = activity.Store(tmp)
only.refresh()
check("no rotated log: the current one only", wall.stats(only.snapshot(), now)["lookups"] == 6)

# a big current log: the rotated one is not read (the first read stays within its size)
check("the rotated log is read within what is left of the first read",
      activity.rotated_tail(DNS, 0) == b"" and activity.rotated_tail(DNS, 10) == b"")

# the 24-hour tiles from stored history: everything, also what memory no longer holds
db = history.connect()
with db:
    rows = [(now - now % 3600 - h * 3600, f"192.0.2.{h % 9 + 1}", "example.com", "", "gambling" if h % 5 == 0 else "",
             1000 + h, 3 if h % 5 == 0 else 0, 1 if h % 5 == 0 else 0, 0, 0) for h in range(30)]
    db.executemany("INSERT INTO hourly VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
db.close()
day = wall.history_day(now, ttl=0)
since = now - wall.WINDOW
inside = [r for r in rows if r[0] >= since - 1800]
check("24-hour lookups from stored history", day and day["lookups"] == sum(r[5] for r in inside), day)
check("24-hour blocks (warnings included) from stored history",
      day and day["blocks"] == sum(r[6] + r[7] for r in inside), day)
check("the hourly bars add up to the totals", day and sum(h[0] for h in day["hours"]) == day["lookups"]
      and sum(h[1] for h in day["hours"]) == day["blocks"] and len(day["hours"]) == 24, day)
check("top blocked categories from stored history", day and day["categories"][0][0] == "gambling", day)
rep = history.report(sqlite3.connect(history.DB), min(r[0] for r in inside), now + 3600)
check("the same totals as the Reports page for that span",
      day and rep["totals"]["lookups"] == day["lookups"]
      and rep["totals"]["blocks"] + rep["totals"]["warns"] == day["blocks"], (rep["totals"], day))
os.remove(history.DB)
check("no stored history: the counts in memory", wall.history_day(now, ttl=0) is None)

print("all ok" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
