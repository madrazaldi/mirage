import sys, time
from term import *
tool = sys.argv[1]
t = connect(tool, ["bash", "--norc"], ["--stats", "/tmp/mirage-stats-" + tool.replace("/", "-")] if tool not in ("ssh", "mosh") else [])
t0 = time.monotonic()
ok = t.wait_for("$", 20)
print(tool, "connected" if ok else "NOT CONNECTED", f"{time.monotonic()-t0:.2f}s")
lat = []
typed = ""
for ch in "echo hello brave new world":
    typed += ch
    a = time.monotonic(); t.write(ch.encode())
    s = typed
    r = t.pump(2, lambda: s.rstrip() in t.text())
    lat.append((r - a) * 1e3 if r else -1)
    t.pump(0.12)
print("latency ms:", " ".join(f"{x:.0f}" for x in lat))
t.write(b"\r"); t.pump(1.0)
t.write(b"exit 7\r"); t.pump(3)
print(t.text().strip()); print("exited", t.dead, os.waitpid(t.pid, 0)[1] >> 8 if t.dead else "")
if not t.dead: t.close()
