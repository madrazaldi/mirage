#!/usr/bin/env python3
"""Record what a terminal program writes in response to each keystroke.

usage: record.py OUT.json [--cols N] [--rows N] [--settle S] [--gap S] --keys KEYS -- CMD...

KEYS is a Python-escaped string; every character is one keystroke, except that
{left} {right} {bs} {esc} {cr} {home} {end} name special keys and {wait} pauses 1 s.
Output: [[t, "o"|"i", latin1-data], ...]
"""
import argparse, fcntl, json, os, pty, re, select, signal, struct, sys, termios, time

KEYS = {"left": "\x1b[D", "right": "\x1b[C", "bs": "\x7f", "esc": "\x1b", "cr": "\r",
        "home": "\x01", "end": "\x05", "wait": None, "ctrlc": "\x03", "up": "\x1b[A", "down": "\x1b[B"}


def parse_keys(s):
    s = s.encode().decode("unicode_escape")
    out = []
    for m in re.finditer(r"\{(\w+)\}|(.)", s, re.S):
        out.append(KEYS[m[1]] if m[1] else m[2])
    return out


# What a modern terminal (kitty) answers to start-up queries.
def replies(data, state):
    r = b""
    state["tail"] = (state.get("tail", b"") + data)[-4096:]
    t = state["tail"]
    for pat, ans in ((b"\x1b[c", b"\x1b[?62;c"), (b"\x1b[0c", b"\x1b[?62;c"), (b"\x1b[?u", b"\x1b[?0u"),
                     (b"\x1b[6n", b"\x1b[1;1R"), (b"\x1b[>0q", b"\x1bP>|kitty(0.51.1)\x1b\\"),
                     (b"\x1b]11;?", b"\x1b]11;rgb:1010/1010/1010\x1b\\"),
                     (b"\x1b]10;?", b"\x1b]10;rgb:e0e0/e0e0/e0e0\x1b\\")):
        if pat in t:
            r += ans * t.count(pat)
            t = t.replace(pat, b"")
    state["tail"] = t
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--cols", type=int, default=100)
    ap.add_argument("--rows", type=int, default=30)
    ap.add_argument("--settle", type=float, default=6)
    ap.add_argument("--gap", type=float, default=0.25)
    ap.add_argument("--cwd", default=None)
    ap.add_argument("--keys", required=True)
    argv = sys.argv[1:]
    i = argv.index("--")
    a = ap.parse_args(argv[:i])
    cmd = argv[i + 1:]
    pid, fd = pty.fork()
    if pid == 0:
        if a.cwd:
            os.chdir(a.cwd)
        os.environ.update(TERM="xterm-kitty" if os.path.exists("/usr/share/terminfo/x/xterm-kitty") else "xterm-256color",
                          COLORTERM="truecolor")
        for k in list(os.environ):
            if k.startswith(("CLAUDE", "T3", "REX_", "CODEX_")):
                del os.environ[k]
        os.execvp(cmd[0], cmd)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", a.rows, a.cols, 0, 0))
    ev, st, t0 = [], {}, time.monotonic()

    def pump(dur):
        end = time.monotonic() + dur
        while (left := end - time.monotonic()) > 0:
            if select.select([fd], [], [], left)[0]:
                try:
                    d = os.read(fd, 65536)
                except OSError:
                    return False
                ev.append([round(time.monotonic() - t0, 5), "o", d.decode("latin1")])
                if (r := replies(d, st)):
                    os.write(fd, r)
        return True

    pump(a.settle)
    for k in parse_keys(a.keys):
        if k is None:
            pump(1.0)
            continue
        ev.append([round(time.monotonic() - t0, 5), "i", k])
        os.write(fd, k.encode())
        if not pump(a.gap):
            break
    pump(0.5)
    json.dump(ev, open(a.out, "w"))
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)


main()
