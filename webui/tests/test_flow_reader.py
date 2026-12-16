"""The connection-record reader (ids.READER): whole lines only, a line cut off when the memory-only area filled is
skipped, what was read is given back to the memory-only area without losing what Suricata writes meanwhile
(a hole punched; emptying only where that is impossible, and only once all is read), and what was read is compared with the connections Suricata ended
(stats.json) for the "Connection checks" line and the wall warning."""
import json
import os
import sys
import tempfile
import time

tmp = tempfile.mkdtemp()
import subprocess  # noqa: E402
# on a memory-only mount like the box's, where we may (root); else the temporary folder (holes work there too)
tmpfs = subprocess.run(["mount", "-t", "tmpfs", "-o", "size=4m", "tmpfs", tmp], capture_output=True).returncode == 0
os.environ.update(WSA_STATE_DIR=tmp, WSA_IDS_FLOW_FILE=f"{tmp}/flow.json", WSA_IDS_STATS=f"{tmp}/stats.json",
                  WSA_IDS_EVE=f"{tmp}/eve.json", WSA_IDS_FLOW_EMPTY_AT="2000",
                  WSA_IDS_FLOW_FREE_EVERY="2000")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from wsaweb import ids  # noqa: E402

fails = 0


def check(name, ok):
    global fails
    print(("ok   " if ok else "FAIL ") + name)
    fails += not ok


TS = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(int(time.time()) - 30))


def rec(src, back=4, alerted=True):
    return json.dumps({"timestamp": TS, "event_type": "flow", "src_ip": src,
                       "src_port": 1, "dest_ip": "192.0.2.60", "dest_port": 500, "proto": "UDP",
                       "flow": {"pkts_toserver": back + 1, "pkts_toclient": back, "start": TS,
                                "alerted": alerted}}, separators=(",", ":")) + "\n"


R = ids.READER
now = time.time()
R.started = now - 7200
check("no file: nothing read", R.step(now) == 0)
with open(ids.FLOW_FILE, "w") as f:
    f.write(rec("203.0.113.1") + rec("203.0.113.2")[:40])   # the second cut off mid-line
check("whole lines only", R.step(now) == 1 and R.rest)
with open(ids.FLOW_FILE, "a") as f:
    f.write(rec("203.0.113.2")[40:])
check("the rest of a line once it is written", R.step(now) == 1 and not R.rest)
with open(ids.FLOW_FILE, "a") as f:
    f.write('{"timestamp":"2026-01-01T00:00:00.0+0000","event_type":"flo' + rec("203.0.113.3"))   # cut off by a full area
check("a cut-off record is skipped, the next one read", R.step(now) == 1 and not R.rest)
check("records reach the check", ids.FLOWS.connected("203.0.113.3", "192.0.2.60", int(time.time()) - 30) is not None)
with open(ids.FLOW_FILE, "a") as f:
    for i in range(30):
        f.write(rec(f"198.51.100.{i}"))
size = os.path.getsize(ids.FLOW_FILE)
check("past the size: read, and the read part given back (a hole; the file keeps its size)",
      R.step(now) == 30 and os.path.getsize(ids.FLOW_FILE) == size and R.freed == R.pos == size
      and os.stat(ids.FLOW_FILE).st_blocks * 512 < size)
print(f"     (on {'a memory-only mount' if tmpfs else 'the temporary folder'})")

# Suricata writes while a slow round is being read (the old reader then emptied the file: all of it lost)
take = ids.FLOWS.take
late = [rec(f"192.0.2.{i}") for i in range(20)]


def slow_take(raw, now=None):
    if late:
        with open(ids.FLOW_FILE, "a") as f:
            f.writelines(late)
        late.clear()
    take(raw, now)


ids.FLOWS.take = slow_take
with open(ids.FLOW_FILE, "a") as f:
    for i in range(30):
        f.write(rec(f"198.51.100.{i}"))
got = R.step(now)
ids.FLOWS.take = take
check("records written during a slow round are read in the next one, none lost", got == 30 and R.step(now) == 20)

# a restart: a new reader starts at the first record still there, past the parts given back
R2 = ids._FlowReader()
with open(ids.FLOW_FILE, "a") as f:
    f.write(rec("203.0.113.4"))
check("after a restart, only what was not read yet", R2.step(now) == 1)

# the evidence file is written once per round, not once per connection
saves = []
save = ids.FLOWS._save
ids.FLOWS._save = lambda: (saves.append(1), save())
ids.FLOWS.watch.update({f"198.51.100.{i}": time.time() for i in range(30)})
with open(ids.FLOW_FILE, "a") as f:
    for i in range(30):
        f.write(rec(f"198.51.100.{i}", alerted=False))
check("evidence from 30 connections, written once", R.step(now) == 30 and len(saves) == 1)
ids.FLOWS._save = save
check("... and kept", ids.FLOWS.connected("198.51.100.29", "192.0.2.60", int(time.time()) - 30) is not None)

# no holes possible here: emptied, but only when everything in it has been read
ids._punch = lambda fd, n: False
R3 = ids._FlowReader()
os.remove(ids.FLOW_FILE)
with open(ids.FLOW_FILE, "a") as f:
    for i in range(30):
        f.write(rec(f"198.51.100.{i}"))
late[:] = [rec("192.0.2.77")]
ids.FLOWS.take = slow_take
got = R3.step(now)
ids.FLOWS.take = take
check("no holes: not emptied while something unread came in", got == 30 and os.path.getsize(ids.FLOW_FILE) > R3.pos - 1
      and not R3.can_punch)
check("... read next round, then emptied", R3.step(now) == 1 and os.path.getsize(ids.FLOW_FILE) == 0 and R3.pos == 0)
with open(ids.FLOW_FILE, "a") as f:
    f.write(rec("203.0.113.4"))
check("after emptying, read from the start", R3.step(now) == 1)
os.truncate(ids.FLOW_FILE, 0)
with open(ids.FLOW_FILE, "a") as f:
    f.write(rec("192.0.2.5"))
check("emptied by someone else (smaller): start again", R3.step(now) == 1)
R = ids.READER

# missed count: Suricata ended N connections a minute, the reader read 34 in all
check("no stats: no figures", ids.flow_checks(now) is None)


def stats(per_min, minutes=10):
    with open(ids.STATS, "w") as f:
        for i in range(minutes, 0, -1):
            t = now - (i - 1) * 60
            ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(t))
            st = {"new_delta": 0, "established_delta": per_min, "closed_delta": 0, "local_bypassed_delta": 0,
                  "capture_bypassed_delta": 0, "established": per_min * 100}
            f.write(json.dumps({"timestamp": ts, "event_type": "stats", "stats": {"flow": {"end": {"state": st},
                                                                                           "total": 9}}}) + "\n")


R.per_min = {int(now // 60) - i: 30 for i in range(10)}   # 300 read over 10 minutes
stats(30)
fc = ids.flow_checks(now)
check("all read: none missed", fc and fc["ended"] == 300 and fc["missed"] == 0 and fc["pct"] == 0.0 and fc["minutes"] == 10)
stats(40)
fc = ids.flow_checks(now)
check("missed: counted", fc["ended"] == 400 and fc["missed"] == 100 and fc["pct"] == 25.0)
R.started = now - 125
fc = ids.flow_checks(now)
check("only minutes the reader was there for", fc["ended"] == 40 and fc["minutes"] == 1)
R.started = now - 7200
ids.enabled = lambda: True
ids._rules = lambda: {"count": 1}
ids._state = lambda *a: "active"
ids.capture = lambda *a, **k: None
w = [a for a in ids.box_alert(now) if a["kind"] == "ids_flows_missed"]
check("over 5% missed in an hour: wall warning", len(w) == 1 and w[0]["pct"] == 25.0 and w[0]["level"] == "warning")
stats(40, minutes=4)   # 160 connections: too few to warn about
check("too few connections: no warning", not [a for a in ids.box_alert(now) if a["kind"] == "ids_flows_missed"])
stats(31)
check("under 5%: no warning", not [a for a in ids.box_alert(now) if a["kind"] == "ids_flows_missed"])
with open(ids.STATS, "w") as f:
    f.write('{"timestamp":"2020-01-01T00:00:00.000000+0000","event_type":"stats","stats":{"flow":{"end":{"state":{}}}}}\n')
check("old figures: none", ids.flow_checks(now) is None)
if tmpfs:
    subprocess.run(["umount", "-l", tmp])
sys.exit(1 if fails else 0)
