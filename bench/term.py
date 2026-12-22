"""A scripted user in front of an independent terminal emulator (pyte)."""
import fcntl, os, pty, re, select, signal, struct, subprocess, termios, time
import pyte

UNSUPPORTED = re.compile(rb"\x1b\[[<>=?][0-9;:]*[ -/]*[uqmpnc]|\x1b\[[0-9;]* q|\x1b[P_^X].*?\x1b\\|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-B]", re.S)
PARTIAL = re.compile(rb"\x1b(?:\[[0-9;:<=>?]*[ -/]*|[P_^X\]](?:[^\x07\x1b]|\x1b(?!\\))*|[()])?$", re.S)
HOME = os.path.expanduser("~")
TOOLS = f"{HOME}/.cache/mirage-tools"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = {"rust": f"{ROOT}/rust/target/release/mirage"}


class Term:
    def __init__(self, argv, cols=100, rows=30, env=None, emulate=True):
        self.cols, self.rows, self.emulate = cols, rows, emulate
        self.screen = pyte.HistoryScreen(cols, rows, history=5000)
        self.stream = pyte.ByteStream(self.screen)
        self.raw, self.carry, self.q, self.log = 0, b"", b"", []
        self.keep = b""
        e = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor", LANG="C.UTF-8", **(env or {}))
        self.t0 = time.monotonic()
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            time.sleep(0.05)
            os.execvpe(argv[0], argv, e)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.dead = False

    def write(self, b):
        os.write(self.fd, b)

    def feed(self, d):
        self.raw += len(d)
        self.keep = (self.keep + d)[-200000:]
        d = self.carry + d
        m = PARTIAL.search(d[-4096:])
        cut = len(d) - (len(m[0]) if m else 0)
        self.carry, d = d[cut:], d[:cut]
        i = 0
        for m in re.finditer(rb"\x1b\[(6n|c|0c|\?u|>0?q)|\x1b\](1[01]);\?(?:\x07|\x1b\\)|\x1b\[\?2026\$p", d):
            if self.emulate:
                self.stream.feed(UNSUPPORTED.sub(b"", d[i:m.start()]))
            i = m.end()
            k = m[1] or m[2] or b"p"
            c = self.screen.cursor
            self.write({b"6n": b"\x1b[%d;%dR" % (c.y + 1, min(c.x, self.cols - 1) + 1), b"c": b"\x1b[?62;22c", b"0c": b"\x1b[?62;22c", b"?u": b"\x1b[?0u",
                        b">q": b"\x1bP>|kitty(0.51.1)\x1b\\", b">0q": b"\x1bP>|kitty(0.51.1)\x1b\\", b"10": b"\x1b]10;rgb:e0e0/e0e0/e0e0\x1b\\",
                        b"11": b"\x1b]11;rgb:1010/1010/1010\x1b\\", b"p": b"\x1b[?2026;2$y"}[k])
        if self.emulate:
            self.stream.feed(UNSUPPORTED.sub(b"", d[i:]))

    def pump(self, dur, until=None):
        """Runs for dur seconds or until until(now) is true; returns the time it became true."""
        end = time.monotonic() + dur
        while True:
            left = end - time.monotonic()
            if left <= 0 or self.dead:
                return None
            if select.select([self.fd], [], [], min(left, 0.25))[0]:
                now = time.monotonic()
                try:
                    d = os.read(self.fd, 1 << 16)
                except OSError:
                    d = b""
                if not d:
                    self.dead = True
                    return None
                self.feed(d)
                if until and until():
                    return now

    def text(self):
        return "\n".join(l.rstrip() for l in self.screen.display)

    def wait_for(self, s, dur=20):
        if s in self.text():
            return True
        return self.pump(dur, lambda: s in self.text())

    def close(self):
        try:
            os.kill(self.pid, signal.SIGHUP)
            for _ in range(50):
                if os.waitpid(self.pid, os.WNOHANG)[0]:
                    return
                self.pump(0.02)
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        except OSError:
            pass


def connect(tool, cmd, extra=(), **kw):
    """Starts `cmd` on the lab server through ssh, mosh or mirage."""
    host = os.environ.get("REAL_HOST")
    if host:  # a real machine instead of the lab
        if tool == "ssh":
            return Term(["ssh", "-t", host, *cmd], **kw)
        return Term([os.environ.get("REAL_BIN") or BIN[tool], *extra, host, "--", *cmd], **kw)
    F = os.environ["LAB"] + "/ssh"
    if tool == "ssh":
        return Term(["ssh", "-F", F, "-t", "lab", *cmd], **kw)
    if tool == "mosh":
        out = subprocess.run(["ssh", "-F", F, "lab", f"env LANG=C.UTF-8 {TOOLS}/mosh/usr/bin/mosh-server", "new", "-s", "-c", "256", "-l", "LANG=C.UTF-8", "--", *cmd],
                             capture_output=True, text=True).stdout
        m = re.search(r"MOSH CONNECT (\d+) (\S+)", out)
        return Term([f"{TOOLS}/mosh/usr/bin/mosh-client", "10.9.0.2", m[1]], env={"MOSH_KEY": m[2]}, **kw)
    client, _, server = tool.partition("/")
    return Term([BIN[client], "--ssh", f"ssh -F {F}", "--remote", BIN[server or client], *extra, "lab", "--", *cmd], **kw)


def traffic():
    """Bytes on the emulated wire so far (received, sent), headers included."""
    if os.environ.get("REAL_HOST"):
        return 0, 0
    for l in open("/proc/net/dev"):
        if "vc:" in l:
            f = l.split(":")[1].split()
            return int(f[0]), int(f[8])
