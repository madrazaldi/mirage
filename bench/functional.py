"""Functional tests, run inside lab.sh: functional.py TOOL CASE"""
import hashlib, random, sys, tempfile
from term import *
tool, case = sys.argv[1:3]
L = os.environ["LAB"]
client, _, server = tool.partition("/")
OPT = ["--ssh", f"ssh -F {L}/ssh", "--remote", BIN[server or client]]
fails = []
def check(name, ok, info=""):
    print(("  ok   " if ok else "  FAIL ") + f"{tool:9} {case}: {name}" + ("" if ok else f"  {info!r}"))
    if not ok: fails.append(name)
def bash(extra=(), **kw):
    t = connect(tool, ["bash", "--norc"], extra, **kw)
    if not t.wait_for("$", 20): check("connects", False, t.text())
    t.pump(0.4)
    return t
def cli(*a):
    return subprocess.run([BIN[client], *a[:1], *OPT, *a[1:]], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
def typ(t, s, gap=0.05):
    for c in s:
        t.write(c.encode()); t.pump(gap)
def screens(t, dur):
    """Every distinct screen shown while running."""
    out, end = [t.text()], time.monotonic() + dur
    while time.monotonic() < end:
        if t.pump(end - time.monotonic(), lambda: True): out.append(t.text())
    return out

if case == "password":
    t = bash()
    typ(t, "echo warm up\r"); t.pump(0.6)
    for slow in (0, 0.2):
        typ(t, f"clear; python3 -c 'import getpass, time; time.sleep({slow}); print(len(getpass.getpass()))'"); t.write(b"\r"); t.pump(0.02)
        seen = []
        for c in "hunter2xyz":   # typed straight away, before the prompt can have arrived
            t.write(c.encode()); seen += screens(t, 0.06)
        seen += screens(t, 0.5)
        # Until the program turns echo off, the remote terminal itself echoes, with ssh too. Nothing beyond that may show.
        m = re.search(r"^(\w*)Password:", t.text(), re.M); more = "hunter2xyz"[:len(m[1]) + 1] if m else ""
        leak = lambda s: any(l.startswith(more) for l in s.split("\n"))
        check(f"nothing typed ahead is shown that ssh would not show (prompt after {slow} s)", m and not any(leak(s) for s in seen), (m and m[1], [s for s in seen if leak(s)][:1]))
        t.write(b"\r"); t.pump(0.6)
    typ(t, "clear; python3 -c 'import getpass; print(len(getpass.getpass()))'"); t.write(b"\r"); t.pump(0.4); t.wait_for("Password:", 5); seen = []
    for c in "hunter2xyz": t.write(c.encode()); seen += screens(t, 0.06)
    seen += screens(t, 0.4); t.write(b"\r"); t.pump(0.6)
    check("nothing typed at the prompt is shown", not any("h" in s.split("Password:")[-1] for s in seen) and "10" in t.text(), t.text())
    typ(t, "read -s X; echo got ${#X}\r"); t.pump(0.6)
    seen = []
    for c in "sekrit": t.write(c.encode()); seen += screens(t, 0.06)
    seen += screens(t, 0.4); t.write(b"\r"); t.pump(0.6)
    check("read -s", not any("sek" in s for s in seen) and "got 6" in t.text(), t.text())
elif case == "vim":
    ed = next(e for e in ("nvim", "vim", "vi") if subprocess.run(["which", e], capture_output=True).returncode == 0)
    t = bash()
    typ(t, f"{ed} -u NONE -n /tmp/x$$\r"); t.pump(1.0)
    base = t.text(); seen = []
    for c in "jlhkjlwb": t.write(c.encode()); seen += screens(t, 0.08)
    seen += screens(t, 0.6)
    check("commands are not echoed", all(s.split("\n")[0].strip() == base.split("\n")[0].strip() for s in seen), [s.split("\n")[0] for s in seen][-1:])
    t.write(b"i"); t.pump(0.4); typ(t, "some inserted text"); 
    a = time.monotonic(); t.write(b"Z"); r = t.pump(1, lambda: "textZ" in t.text())
    check("insert mode is instant", r and r - a < 0.03, r and r - a)
    t.pump(0.4); t.write(b"\x1b"); t.pump(0.4); typ(t, ":q!\r"); t.pump(0.8)
    check("back at the shell", t.text().rstrip().endswith("$"), t.text())
elif case == "session":
    t = bash()
    typ(t, "for i in {1..60}; do echo line $i; done; cat\r", 0.01); t.pump(0.8)
    typ(t, "working on it"); t.pump(0.4)
    want = t.text(); t.close(); time.sleep(0.6)
    r = cli("ls", "lab"); check("listed as detached", "detached" in r.stdout and "cat" in r.stdout, r.stdout + r.stderr)
    t = Term([BIN[client], "attach", *OPT, "lab"]); t.wait_for("working on it", 15); t.pump(0.3)
    check("screen restored", t.text().strip() == want.strip(), t.text())
    hist = "".join("".join(l[c].data for c in range(20)) for l in t.screen.history.top)
    check("scrollback restored", "line 5 " in hist, len(hist))
    typ(t, " still alive"); t.pump(0.4); check("input works", "working on it still alive" in t.text())
    u = Term([BIN[client], "attach", *OPT, "lab", cli("ls", "lab").stdout.split()[0]]); u.wait_for("still alive", 15)
    t.pump(1.5); check("old client told", t.dead or "somewhere else" in t.text(), t.text()[-200:])
    u.write(b"\x04\x04"); u.pump(0.6); check("takeover works", "$" in u.text().split("\n")[-1] or u.text().rstrip().endswith("$"), u.text()[-100:])
    u.close(); time.sleep(1.0)
    r = cli("ls", "lab"); check("idle shell ends with its window", "no sessions" in r.stdout, r.stdout)
elif case == "roam":       # the hook moves the client to another address after 4 s
    t = bash(); typ(t, "echo before\r"); t.pump(4.5)
    typ(t, "echo after\r"); ok = t.pump(6, lambda: t.text().count("after") == 2)
    check("survives an address change", ok, t.text())
elif case == "outage":     # the hook drops everything from 3 s to 10 s
    t = bash(); t.pump(3.2)
    typ(t, "echo queued keys\r"); t.pump(5)
    check("says so", "no contact" in t.text(), t.text())
    ok = t.pump(12, lambda: t.text().count("queued keys") == 2); t.pump(1.3)
    check("recovers", ok, t.text()); check("banner gone", "no contact" not in t.text(), t.text())
elif case == "idle":       # a pause, then typing on a slow link: nothing is wrong, so nothing may be reported
    t = bash(); typ(t, "echo hi\r"); t.pump(4.5); seen = []
    for c in "echo again": t.write(c.encode()); seen += screens(t, 0.1)
    seen += screens(t, 0.8)
    check("no false alarm after a pause", not any("mirage:" in s for s in seen), [s for s in seen if "mirage:" in s][:1])
elif case == "tailnet":    # the hook blocks UDP to the address ssh used, but not to the server's Tailscale one
    t = bash(["--stats", f"{L}/stats"]); typ(t, "echo direct\r"); t.pump(1); ok = t.text().count("direct") == 2
    typ(t, "exit\r"); t.pump(2); st = open(f"{L}/stats").read()
    check("finds the Tailscale address by itself", ok and '"relay":false' in st, st)
elif case == "noudp":      # the hook blocks UDP
    a = time.monotonic(); t = bash(); check(f"falls back to ssh ({time.monotonic() - a:.1f} s)", "$" in t.text())
    typ(t, "echo over ssh\r"); t.pump(1); check("works", t.text().count("over ssh") == 2, t.text())
elif case == "paste":
    d = "".join(random.choice("abcdefghij klmnop") for _ in range(60)) + "\n"; d = "".join(f"{i} {d}" for i in range(900))
    f = f"{L}/paste"
    t = bash()
    typ(t, f"stty -echo; cat > {f}\r", 0.01); t.pump(0.5)
    b = d.encode(); i = 0
    while i < len(b): i += os.write(t.fd, b[i:i + 2000]); t.pump(0.002)
    t.pump(1.0); t.write(b"\x04"); t.pump(1.0)
    got = open(f).read(); os.unlink(f)
    check("50 KB arrives intact", got == d, (len(got), len(d)))
elif case == "bulk":
    f = f"{L}/bulk"; rnd = random.Random(3)
    data = "".join(f"\x1b[3{rnd.randrange(8)}m{i}\x1b[0m {rnd.random()} \u4f60\u597d caf\u00e9 {'x' * rnd.randrange(90)}\r\n" for i in range(60000)).encode()
    open(f, "wb").write(b"<<BEGIN>>" + data + b"<<END>>")
    t = connect(tool, [f"stty -opost; cat {f}; sleep 0.5"], emulate=False)
    got = b""; t.keep = b""; orig = t.feed
    chunks = []
    def feed(d): chunks.append(d); orig(d)
    t.feed = feed; a = time.monotonic(); t.pump(40, lambda: b'<<END>>' in t.keep[-70000:]); dt = time.monotonic() - a
    got = b"".join(chunks); got = got[got.find(b"<<BEGIN>>") + 9:got.find(b"<<END>>")]
    os.unlink(f)
    check(f"{len(data) / 1e6:.1f} MB identical", got == data, (len(got), len(data)))
elif case == "modes":
    t = connect(tool, [r'''exec sh -c "printf '\033[?1049h\033[?1003h\033[?2004h\033[>5u\033[?25l\033[3;10rhi'; sleep 1; kill -9 \$\$"'''])
    t.pump(6); k = t.keep
    check("terminal restored after a crash", all(s in k for s in (b"\x1b[?1049l", b"\x1b[?1003l", b"\x1b[?2004l", b"\x1b[<u", b"\x1b[?25h")), k[-200:])
    check("exit status", os.waitpid(t.pid, 0)[1] >> 8 == 137)
elif case == "interrupt":
    t = bash(); t.emulate = False; t.write(b"yes $RANDOM-some-output-to-flood-the-link\r"); t.pump(2.0)
    t.keep = b""; a = time.monotonic(); t.write(b"\x03"); r = t.pump(8, lambda: b"^C" in t.keep and t.keep.rstrip().endswith(b"$"))
    check(f"Ctrl-C stops a flood ({(r or 0) - a:.2f} s)", r and r - a < 1.0)
elif case == "resize":
    t = bash(); fcntl.ioctl(t.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 20, 70, 0, 0)); t.screen.resize(20, 70); os.kill(t.pid, signal.SIGWINCH); t.pump(0.6)
    typ(t, "stty size\r"); t.pump(0.6); check("new size reaches the program", "20 70" in t.text(), t.text())
sys.exit(bool(fails))
