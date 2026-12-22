"""usage (inside lab.sh): connect.py TOOL OUT.json    Median time from launch to first output."""
import json, statistics, sys
from term import *
v = []
for _ in range(7):
    a = time.monotonic(); t = connect(sys.argv[1], ["echo", "READY-NOW"], emulate=False)
    e = t.pump(15, lambda: b"READY-NOW" in t.keep); v.append((e - a) * 1e3 if e else 15e3); t.pump(1.0); t.close()
json.dump(dict(tool=sys.argv[1], ms=round(statistics.median(v))), open(sys.argv[2], "w")); print(sys.argv[1], [round(x) for x in v])
