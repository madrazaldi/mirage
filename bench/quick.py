#!/usr/bin/env python3
"""Times typing over a real connection, using only the standard library (Linux and macOS).

usage: quick.py CMD...      e.g.  quick.py ssh -t myserver bash --norc
                                  quick.py mirage myserver -- bash --norc
Types letters into whatever CMD opens and reports how long each takes to appear. Never presses Enter."""
import fcntl, os, pty, re, select, signal, struct, sys, termios, time
cmd = sys.argv[1:]
pid, fd = pty.fork()
if pid == 0:
    time.sleep(0.1)
    os.environ.update(TERM="xterm-256color")
    os.execvp(cmd[0], cmd)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
def pump(dur, want=None):
    buf, end = b"", time.monotonic() + dur
    while (left := end - time.monotonic()) > 0:
        if select.select([fd], [], [], left)[0]:
            try: d = os.read(fd, 65536)
            except OSError: break
            if not d: break
            buf += d
            for q, a in ((b"\x1b[6n", b"\x1b[1;1R"), (b"\x1b[c", b"\x1b[?62;22c"), (b"\x1b[?u", b"\x1b[?0u")):
                for _ in range(d.count(q)): os.write(fd, a)
            if want and want in re.sub(rb"\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)?|[()].)", b"", buf): return time.monotonic()
    return None if want else buf
a = time.monotonic(); first = pump(30, b" "); print(f"first output after {(first or 0) - a:.2f} s"); pump(6)
lat = []
for c in "the quick brown fox jumps over a lazy dog and types on":
    a = time.monotonic(); os.write(fd, c.encode())
    if c == " ": pump(0.13); continue
    r = pump(1.5, c.encode()); lat.append((r - a) * 1e3 if r else 1500.0)
    pump(max(0, 0.13 - (time.monotonic() - a)))
v = sorted(lat); print("per key ms:", " ".join(f"{x:.0f}" for x in lat)); print(f"median {v[len(v)//2]:.1f} ms, p90 {v[int(len(v)*.9)]:.1f} ms, max {v[-1]:.1f} ms")
os.kill(pid, signal.SIGHUP); time.sleep(0.5)
