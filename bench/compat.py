"""Everything ssh can do besides a terminal, run inside lab.sh: compat.py CASE
Where it makes sense the same command also runs through ssh, and the results must be equal."""
import hashlib, random, socket, sys, threading
from term import *
case = sys.argv[1]
L = os.environ["LAB"]; H = f"{L}/home"; os.makedirs(H, exist_ok=True)
SSH = ["ssh", "-F", f"{L}/ssh"]
MRG = [f"{L}/mrg"]
open(MRG[0], "w").write(f'#!/bin/sh\nexec {BIN["rust"]} -F {L}/ssh --remote {BIN["rust"]} "$@"\n'); os.chmod(MRG[0], 0o755)
os.environ["XDG_CACHE_HOME"] = f"{L}/cache"
fails = []
def check(name, ok, info=""):
    print(("  ok   " if ok else "  FAIL ") + f"{case}: {name}" + ("" if ok else f"  {str(info)[:600]!r}"), flush=True)
    if not ok: fails.append(name)
def run(argv, input=None, timeout=25, **kw):
    kw.setdefault("stdin", subprocess.DEVNULL if input is None else None)
    if input is not None: kw.pop("stdin"); kw["input"] = input
    try: r = subprocess.run(argv, capture_output=True, timeout=timeout, **kw)
    except subprocess.TimeoutExpired as e: return "TIMEOUT", e.stdout, e.stderr
    return r.returncode, r.stdout, r.stderr
def same(name, args, input=None, norm=lambda x: x):
    a, b = (norm(run(t + args, input)) for t in (SSH, MRG))
    check(name, a == b, (a, b))
def bg(argv, **kw):
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw); PROCS.append(p); return p
PROCS = []
def until(f, dur=10):
    end = time.monotonic() + dur
    while time.monotonic() < end:
        try:
            r = f()
            if r: return r
        except OSError: pass
        time.sleep(0.03)
def server(path_or_port, reply=None):
    """An echo server that upper-cases, on the side it is started on."""
    s = socket.socket(socket.AF_UNIX if isinstance(path_or_port, str) else socket.AF_INET); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(path_or_port if isinstance(path_or_port, str) else ("127.0.0.1", path_or_port)); s.listen(50)
    def one(c):
        while (d := c.recv(65536)): c.sendall(d.upper())
        c.sendall(b"<eof>"); c.close()
    def loop():
        while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
def talk(addr, d=b"hello", first=b""):
    s = socket.socket(socket.AF_UNIX if isinstance(addr, str) else socket.AF_INET); s.settimeout(8); s.connect(addr if isinstance(addr, str) else ("127.0.0.1", addr))
    if first: s.sendall(first)
    s.sendall(d); s.shutdown(socket.SHUT_WR); r = b""
    while (x := s.recv(65536)): r += x
    s.close(); return r
# The same server for the far side, run there through plain ssh.
FAR = f"""import sys,os,socket; sys.path.insert(0,{ROOT + '/bench'!r}); sys.argv=['x','far']; os.environ['LAB']={L!r}
exec(open({os.path.abspath(__file__)!r}).read().split('# ---- ' + 'cases')[0]); server(%r); print('up',flush=True); time.sleep(60)"""
def far(port):
    open(f"{L}/far{str(port).replace('/', '_')}.py", "w").write(FAR % port)
    p = bg([*SSH, "lab", sys.executable, f"{L}/far{str(port).replace('/', '_')}.py"]); p.stdout.readline()
# ---- cases
rnd = random.Random(5)
if case == "far": pass
elif case == "sniff":      # started by the hook of "hide", with the rights to do it
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.bind(("vc", 0))
    while True:
        d, a = s.recvfrom(2000)
        if len(d) > 42 and d[23] == 17: print(time.monotonic(), int(a[2] == 4), len(d), flush=True)
elif case == "exec":
    same("output, errors and status", ["lab", "echo out; echo err >&2; exit 7"])
    same("input", ["lab", "wc -c; exit 3"], b"x" * 100000)
    same("quoting", ["lab", "echo", "'a  b'", "$HOME", "\"it's\"", "|", "tr", "a-z", "A-Z"])
    same("killed by a signal", ["lab", "sh -c 'kill -9 $$'"], norm=lambda r: r[0])
    same("no such command", ["lab", "definitely-not-there"], norm=lambda r: (r[0], b"definitely-not-there" in r[2]))
    same("login shell from input", ["lab"], b"echo hi; exit 4\n", norm=lambda r: (r[0], r[1]))
    same("-n", ["-n", "lab", "cat; echo done"], b"unused")
    skip = re.compile(rb"^(SSH_(CLIENT|CONNECTION)|XDG_SESSION_ID|PWD|SHLVL|_)=.*\n", re.M)
    # A shell that sets up PATH may do so twice, which changes nothing about what is found where.
    once = lambda m: b"PATH=" + b":".join(dict.fromkeys(m[1].split(b":")))
    a, b = (set(re.sub(rb"^PATH=(.*)", once, skip.sub(b"", run(t + ["lab", "env"])[1]), flags=re.M).split(b"\n")) for t in (SSH, MRG)); check("environment", a == b, [l.split(b"=")[0] for l in a ^ b])  # names only
    same("a long command", ["lab", "echo " + "y" * 60000 + " | md5sum"])
    same("options after the host", ["lab", "-T", "echo ok"])
elif case == "streams":
    data = rnd.randbytes(3_000_000) + b"text line\n" * 300_000; h = hashlib.md5(data).hexdigest().encode()
    r = run([*MRG, "lab", "md5sum"], data); check("6 MB in, half of it random", r[1].startswith(h), r)
    open(f"{H}/big", "wb").write(data)
    r = run([*MRG, "lab", f"cat {H}/big"]); check("6 MB out", hashlib.md5(r[1]).hexdigest().encode() == h, (r[0], len(r[1]), r[2]))
    r = run([*MRG, "lab", "cat"], data); check("6 MB there and back at once", r[1] == data, (r[0], len(r[1]), r[2]))
    a = time.monotonic(); r = run(["sh", "-c", f"{MRG[0]} lab yes | head -2"]); check(f"a closed pipe stops the command ({time.monotonic() - a:.1f} s)", r[1] == b"y\ny\n" and time.monotonic() - a < 5, r)
    r = run([*SSH, "lab", "sleep 0.5; pgrep -x yes"]); check("nothing is left running", r[1] == b"", r)
    r = run(["sh", "-c", f"yes | {MRG[0]} lab 'head -c 4'"]); check("a command that ignores its input", r[1] == b"y\ny\n", r)
    r = run(["sh", "-c", f"for i in 1 2 3; do {MRG[0]} -n lab echo $i; done"]); check("in a loop", r[1] == b"1\n2\n3\n", r)
    p = bg([*MRG, "lab", "echo go; sleep 30"]); p.stdout.readline(); a = time.monotonic(); p.send_signal(signal.SIGINT); rc = p.wait(5); check("Ctrl-C ends it at once", rc == 255 and time.monotonic() - a < 0.5, (rc, time.monotonic() - a))
elif case == "ttys":
    t = Term([*MRG, "lab", "tty; stty size; echo $TERM"]); t.pump(6, lambda: "xterm" in t.text()); check("a command typed at a terminal gets one", "/dev/pts" in t.text() and "30 100" in t.text(), t.text())
    r = run([*MRG, "-tt", "lab", "tty; echo err >&2"]); s = run([*SSH, "-tt", "lab", "tty; echo err >&2"]); norm = lambda x: re.sub(rb"\d+", b"N", x[1] or b""); check("-tt without a terminal here", norm(r) == norm(s) and r[0] == 0, (r, s))
    t = Term(["sh", "-c", f"{MRG[0]} -t lab 'tty; stty size; read x; echo got $x' | tee {H}/tee"]); t.pump(6, lambda: "30 100" in t.text()); t.write(b"abc\r"); t.pump(3, lambda: "got abc" in t.text()); check("-t with output to a pipe", "/dev/pts" in t.text() and "got abc" in open(f"{H}/tee").read(), t.text())
    t = Term(["sh", "-c", f"{MRG[0]} -t lab 'cat' | cat"]); t.pump(3); t.write(b"x\r"); t.pump(0.5); t.write(b"~."); t.pump(3); check("~. works there too", t.dead, t.text())
    t = Term([*MRG, "-T", "lab", "sh"]); t.pump(2.0); t.write(b"tty\n"); t.pump(4, lambda: "not a tty" in t.text()); check("-T", "not a tty" in t.text(), t.text()); t.close()
elif case == "escapes":
    t = Term(["bash", "--norc", "-i"]); t.pump(0.5); t.write(f"{MRG[0]} lab -- bash --norc\r".encode()); t.pump(2.5); t.write(b"PS1='far> '\r"); t.wait_for("\nfar> ", 5)
    t.write(b"echo a~b ~~\r"); t.pump(0.6); check("~ inside a line is just a ~", "a~b" in t.text().split("\n")[-1] or t.text().count("a~b") == 2, t.text())
    t.write(b"~?"); t.pump(0.6); check("~? helps", "suspend" in t.text(), t.text())
    t.write(b"\r"); t.pump(0.3); t.write(b"~~x"); t.pump(0.5); check("~~ types one", re.search(r"^far> ~x$", t.text(), re.M), t.text()[-200:]); t.write(b"\x15"); t.pump(0.3)
    t.write(b"\r"); t.pump(0.3); t.write(b"~\x1a"); t.pump(1); t.write(b"echo local $((6*7))\r"); t.pump(0.6); check("~^Z suspends", "local 42" in t.text(), t.text())
    t.write(b"fg\r"); t.pump(1.0); t.write(b"echo back $((6*8))\r"); t.pump(1.0); check("fg brings the screen back", "back 48" in t.text() and "far> " in t.text(), t.text())
    t.write(b"\r"); t.pump(0.3); t.write(b"~."); t.pump(1.0); t.write(b"echo now $((7*7))\r"); t.pump(0.5); check("~. leaves", "now 49" in t.text(), t.text())
elif case == "hide":       # packets must say neither when nor how many keys were pressed
    def sizes(extra, keys):
        t = Term([*MRG, *extra, "lab", "--", "bash", "--norc"]); t.wait_for("$", 8); t.pump(1.5 if not extra else 2)
        a = time.monotonic()
        for k in keys: t.write(k); t.pump(0.07)
        t.pump(0.9); b = time.monotonic(); time.sleep(0.1); got = [(int(l[1]), int(l[2])) for l in map(str.split, open(f"{L}/sniff")) if a < float(l[0]) < b]
        text = t.text(); t.close(); return [n for out, n in got if out], [n for out, n in got if not out], text
    out, back, text = sizes(["--hide-typing"], [b"a", b"b", b"\x1b[D", b"c"]); check("typing works", "acb" in text, text)
    check("a steady stream of equal packets leaves", len(out) > 40 and len(set(out)) == 1, out); check("and equal ones come back", len(set(back)) == 1, back)
    out, _, _ = sizes([], [b"a", b"b", b"c", b"d"]); check(f"only on request ({len(out)} packets for 4 keys)", len(out) < 20, out)
elif case == "files":
    os.makedirs(f"{H}/src/sub"); blob = rnd.randbytes(400_000); open(f"{H}/src/a b", "wb").write(blob); open(f"{H}/src/sub/t", "w").write("text\n" * 50000)
    env = dict(os.environ, PATH=os.environ["PATH"])
    def tree(d): return sorted((os.path.relpath(os.path.join(r, f), d), hashlib.md5(open(os.path.join(r, f), "rb").read()).hexdigest()) for r, _, fs in os.walk(d) for f in fs if ".git/" not in r + "/")
    want = tree(f"{H}/src")
    r = run([*MRG[:1], "version"]); 
    r = run(["scp", "-S", MRG[0], "-r", f"{H}/src", f"lab:{H}/up"]); check("scp -r up", r[0] == 0 and tree(f"{H}/up") == want, r)
    r = run(["scp", "-S", MRG[0], "-r", f"lab:{H}/up", f"{H}/down"]); check("scp -r down", r[0] == 0 and tree(f"{H}/down") == want, r)
    r = run(["scp", "-O", "-S", MRG[0], "-r", f"{H}/src", f"lab:{H}/old"]); check("scp with the old protocol", r[0] == 0 and tree(f"{H}/old") == want, r)
    r = run(["sftp", "-S", MRG[0], "-b", "-", "lab"], f"cd {H}/up\nget sub/t {H}/got\nput {H}/got new\nls\n".encode()); check("sftp", r[0] == 0 and b"new" in r[1] and open(f"{H}/got").read() == "text\n" * 50000, r)
    r = run(["rsync", "-a", "-e", MRG[0], f"{H}/src/", f"lab:{H}/sync/"]); check("rsync up", r[0] == 0 and tree(f"{H}/sync") == want, r)
    open(f"{H}/sync/sub/t", "a").write("more\n"); r = run(["rsync", "-a", "-e", MRG[0], f"lab:{H}/sync/", f"{H}/src/"]); check("rsync down", r[0] == 0 and tree(f"{H}/src") == tree(f"{H}/sync"), r)
    r = run(["sh", "-c", f"tar cf - -C {H}/src . | {MRG[0]} lab 'mkdir {H}/tar && tar xf - -C {H}/tar'"]); check("tar through a pipe", r[0] == 0 and tree(f"{H}/tar") == tree(f"{H}/src"), r)
    g = dict(os.environ, GIT_SSH_COMMAND=MRG[0], GIT_CONFIG_GLOBAL="/dev/null", GIT_AUTHOR_NAME="a", GIT_AUTHOR_EMAIL="a@b", GIT_COMMITTER_NAME="a", GIT_COMMITTER_EMAIL="a@b")
    git = lambda *a: run(["git", *a], env=g)
    git("init", "-q", "--bare", f"{H}/repo"); git("init", "-q", "-b", "main", f"{H}/src"); git("-C", f"{H}/src", "add", "-A"); git("-C", f"{H}/src", "commit", "-qm", "x")
    r = git("-C", f"{H}/src", "push", "-q", f"lab:{H}/repo", "main"); check("git push", r[0] == 0, r)
    r = git("clone", "-q", "-b", "main", f"lab:{H}/repo", f"{H}/clone"); check("git clone", r[0] == 0 and tree(f"{H}/clone") == tree(f"{H}/src"), r)
    r = git("clone", "-q", "-b", "main", f"ssh://lab:2222{H}/repo", f"{H}/clone2"); check("git clone ssh:// with a port", r[0] == 0, r)
    env = dict(os.environ, PATH=f"{L}/bin:" + os.environ["PATH"]); os.makedirs(f"{L}/bin"); os.symlink(BIN["rust"], f"{L}/bin/ssh")
    r = run([f"{L}/bin/ssh", "-F", f"{L}/ssh", "lab", "echo $0; exit 5"], env=env); check("under the name ssh, on a host without mrg", r[0] == 5, r)
elif case == "local":
    far(7001); far(f"{L}/far.sock"); server(7100)
    p = bg([*MRG, "-N", "-L", "8001:localhost:7001", "-L", f"8002:{L}/far.sock", "-L", f"{L}/near.sock:127.0.0.1:7001", "-D", "1080", "-L", "8003:127.0.0.1:9", "lab"])
    check("-L port to port", until(lambda: talk(8001) == b"HELLO<eof>"))
    check("-L on ::1 as well", socket.create_connection(("::1", 8001), 3) is not None)
    check("-L port to socket", talk(8002) == b"HELLO<eof>"); check("-L socket to port", talk(f"{L}/near.sock") == b"HELLO<eof>")
    check("nobody else may use the socket", oct(os.stat(f"{L}/near.sock").st_mode & 0o777) == "0o600", oct(os.stat(f"{L}/near.sock").st_mode))
    big = rnd.randbytes(1_500_000).lower(); got = [None] * 6
    def one(i): got[i] = talk(8001, big)
    ths = [threading.Thread(target=one, args=(i,)) for i in range(6)]; [x.start() for x in ths]; [x.join() for x in ths]
    check("six big ones at once", all(g == big.upper() + b"<eof>" for g in got), [g and len(g) for g in got])
    curl = lambda *a: run(["curl", "-s", "-m", "8", *a])
    http = threading.Thread(target=lambda: None)
    for kind in ("socks5", "socks5h", "socks4", "socks4a"):
        s = subprocess.run(["curl", "-s", "-m", "6", "--http0.9", "-x", f"{kind}://127.0.0.1:1080", "http://127.0.0.1:7001/path"], capture_output=True); check(f"-D {kind}", b"GET /PATH" in s.stdout, s)
    a = time.monotonic(); r = talk(8003); check("a refused connection is closed", r == b"" and time.monotonic() - a < 3, r)
    time.sleep(0.2); p.send_signal(signal.SIGTERM); p.wait(5); e = p.stderr.read(); check("and reported", b"refused" in e, e)
    check("ports are free again", until(lambda: socket.socket().bind(("127.0.0.1", 8001)) is None, 2)); check("the socket is gone", not os.path.exists(f"{L}/near.sock"))
    r = run([*MRG, "-W", "localhost:7001", "lab"], b"via stdio"); check("-W", r[1] == b"VIA STDIO<eof>", r)
    r = run([*MRG, "-W", "localhost:9", "lab"], b""); check("-W refused", r[0] == 255 and b"refused" in r[2], r)
    r = run([*SSH, "-o", f"ProxyCommand={MRG[0]} -W %h:%p lab", "lab", "echo through"]); check("as a ProxyCommand", r[1] == b"through\n", r)
    r = run([*MRG, "-J", "lab", "lab", "echo jumped"]); check("-J", r[1] == b"jumped\n", r)
elif case == "remote":
    server(7100); server(f"{L}/here.sock")
    there = lambda port, first="b''": run([*SSH, "lab", f"python3 -c \"import socket;s=socket.create_connection(('127.0.0.1',{port}),5);s.sendall({first}+b'hey');s.shutdown(1);print(b''.join(iter(lambda:s.recv(999),b'')))\""])
    p = bg([*MRG, "-N", "-R", "9001:localhost:7100", "-R", f"{L}/far.sock:localhost:7100", "-R", f"9002:{L}/here.sock", "-R", "9003", "-R", "0:localhost:7100", "lab"])
    check("-R port to port", until(lambda: b"HEY<eof>" in there(9001)[1]), there(9001))
    check("-R port to socket", b"HEY<eof>" in there(9002)[1])
    r = run([*SSH, "lab", f"python3 -c \"import socket;s=socket.socket(socket.AF_UNIX);s.connect('{L}/far.sock');s.sendall(b'hey');s.shutdown(1);print(b''.join(iter(lambda:s.recv(999),b'')))\""]); check("-R socket to port", b"HEY<eof>" in r[1], r)
    r = there(9003, r"b'\x05\x01\x00\x05\x01\x00\x03\x09localhost\x1b\xbc'"); check("-R SOCKS", b"HEY<eof>" in r[1], r)
    line = p.stderr.readline(); m = re.search(rb"Allocated port (\d+)", line); check("-R 0 reports the port", m and b"HEY<eof>" in there(int(m[1]))[1], line)
    r = run([*SSH, "lab", "ss -Hltn 'sport = :9001'"]); check("only local programs can reach it", b"127.0.0.1:9001" in r[1] and b"0.0.0.0:9001" not in r[1], r)
    r = run([*MRG, "-N", "-o", "ExitOnForwardFailure=yes", "-R", "9001:localhost:1", "lab"], timeout=10); check("ExitOnForwardFailure", r[0] == 255 and b"9001" in r[2], r)
    r = run([*MRG, "-R", "9001:localhost:1", "lab", "echo still"], timeout=10); check("otherwise only a warning", r[1] == b"still\n" and b"9001" in r[2], r)
    r = run([*MRG, "-R", "9005:localhost:7100", "lab", "python3 -c \"import socket;s=socket.create_connection(('127.0.0.1',9005),5);s.sendall(b'hey');s.shutdown(1);print(b''.join(iter(lambda:s.recv(999),b'')))\""]); check("a command finds its forwarding ready", b"HEY<eof>" in r[1], r)
    p.send_signal(signal.SIGTERM); p.wait(5); check("the far port is free again", until(lambda: b"9001" not in run([*SSH, "lab", "ss -Hltn"])[1], 4))
elif case == "background":
    far(7001)
    a = time.monotonic(); r = run([*MRG, "-f", "-N", "-L", "8001:localhost:7001", "lab"], timeout=10); check("-f returns", r[0] == 0, r); check("and is ready", talk(8001) == b"HELLO<eof>")
    r = run(["pkill", "-f", "8001:localhost"]); check("it can be stopped", until(lambda: run(["pgrep", "-f", "8001:localhost"])[1] == b"", 3))
    subprocess.run([*MRG, "-f", "-L", "8002:localhost:7001", "lab", "sleep 1.5"], timeout=10, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); s = socket.create_connection(("127.0.0.1", 8002)); s.sendall(b"a"); s.recv(9); time.sleep(3)
    s.sendall(b"still"); check("an open connection outlives the command", s.recv(9) == b"STILL"); s.close()
    check("then it ends", until(lambda: run(["pgrep", "-f", "8002:localhost"])[1] == b"", 4))
    r = run([*MRG, "-f", "lab", "sleep 0.5; echo hi; echo err >&2"], timeout=10); check("-f keeps the output of a command", r == (0, b"hi\n", b"err\n"), r)
    r = run([*MRG, "-f", "nosuchhost.invalid", "sleep 1"]); check("-f reports failure", r[0] == 255, r)
    r = run([*MRG, "-f", "lab"]); check("-f needs a command", r[0] == 255, r)
elif case == "agent":
    e = dict(os.environ); out = run(["ssh-agent", "-a", f"{L}/agent"])[1].decode(); e["SSH_AUTH_SOCK"] = f"{L}/agent"; pid = re.search(r"PID=(\d+)", out)[1]
    run(["ssh-add", "-q", f"{L}/id"], env=e); want = run(["ssh-add", "-l"], env=e)[1]
    r = run([*MRG, "-A", "lab", "ssh-add -l"], env=e); check("-A", r[1] == want and want, r)
    r = run([*MRG, "-A", "lab", f"ssh -F {L}/ssh -o IdentitiesOnly=no -o IdentityFile=none lab echo hopped"], env=e); check("logging in further with it", r[1] == b"hopped\n", r)
    r = run([*MRG, "lab", "echo \"[$SSH_AUTH_SOCK]\""], env=e); check("not without -A", r[1] == b"[]\n", r)
    t = Term([*MRG, "-A", "lab", "--", "bash", "--norc"], env=e); t.wait_for("$", 8); t.write(b"ssh-add -l\r"); ok = t.pump(3, lambda: "SHA256" in t.text()); check("in a terminal", ok, t.text())
    t.write(b"cat\r"); t.pump(0.4); t.close(); time.sleep(0.5)
    t = Term([BIN["rust"], "attach", "-F", f"{L}/ssh", "--remote", BIN["rust"], "-A", "lab"], env=e); t.wait_for("cat", 8); t.pump(0.3); t.write(b"\x03"); t.pump(0.3); t.write(b"clear\r"); t.pump(0.4); t.write(b"ssh-add -l\r"); ok = t.pump(3, lambda: "SHA256" in t.text()); check("again after attach", ok, t.text()); t.write(b"exit\r"); t.pump(1)
    os.kill(int(pid), 15)
elif case == "limits":     # what the user's settings forbid stays forbidden
    e = dict(os.environ); out = run(["ssh-agent", "-a", f"{L}/agent"])[1].decode(); e["SSH_AUTH_SOCK"] = f"{L}/agent"; pid = re.search(r"PID=(\d+)", out)[1]
    run([*SSH, "lab", "true"]); open(f"{L}/kh2", "w").write(open(f"{L}/kh").read().replace("[10.9.0.2]:2222", "lab"))
    run(["ssh-keygen", "-qN", "", "-f", f"{L}/limited"]); r = run(["ssh-add", "-q", "-h", "lab", "-H", f"{L}/kh2", f"{L}/limited"], env=e); here = run(["ssh-add", "-l"], env=e)[1]; check("(a key for one host only)", r[0] == 0 and b"SHA256" in here, r)
    r = run([*MRG, "-A", "lab", "ssh-add -l"], env=e); check("cannot be used by that host through -A", r[1] == b"The agent has no identities.\n", r)
    run(["ssh-add", "-q", f"{L}/id"], env=e); same("others can", ["-A", "-o", f"IdentityAgent={L}/agent", "lab", "ssh-add -l"])
    r = run([*MRG, "-A", "-o", "IdentityAgent=none", "lab", "ssh-add -l"], env=e); check("IdentityAgent none", b"SHA256" not in r[1] and r[0] == 2, r)
    os.kill(int(pid), 15)
    server(7100); ask = r"b'\x05\x01\x00\x05\x01\x00\x03\x09localhost\x1b\xbc'"
    socks = lambda port: run([*SSH, "lab", f"python3 -c \"import socket;s=socket.create_connection(('127.0.0.1',{port}),5);s.sendall({ask}+b'hey');s.shutdown(1);print(b''.join(iter(lambda:s.recv(999),b'')))\""])[1]
    for i, (v, ok) in enumerate([("none", False), ("localhost:7101", False), ("localhost:7100", True)]):
        p = bg([*MRG, "-N", "-o", f"PermitRemoteOpen={v}", "-R", f"{9003 + i}", "lab"]); r = until(lambda: socks(9003 + i)); check(f"PermitRemoteOpen {v}", r and (b"HEY" in r) == ok, r); p.terminate()
    s = socket.socket(); s.bind(("127.0.0.1", 8040)); s.listen(5)
    for k, f in (("-L", "8040:localhost:1"), ("-R", "9040:localhost:1")):
        if k == "-R": h = bg([*MRG, "-N", "-R", f, "lab"]); until(lambda: b":9040" in run([*SSH, "lab", "ss -Hltn"])[1])
        for how in ([], ["-tt"]):
            r = run([*MRG, *how, "-o", "ExitOnForwardFailure=yes", k, f, "lab", f"touch {L}/ran"]); time.sleep(0.2); check(f"ExitOnForwardFailure, {k} {' '.join(how)}: nothing runs", r[0] == 255 and not os.path.exists(f"{L}/ran"), r)
    t = Term([*MRG, "-o", "ExitOnForwardFailure=yes", "-R", "9040:localhost:1", "lab", f"touch {L}/ran"]); t.pump(5); check("nor at a terminal", t.dead and not os.path.exists(f"{L}/ran"), t.text())
    t = Term([*MRG, "-o", "ExitOnForwardFailure=yes", "-R", "9040:localhost:1", "lab", f"touch {L}/ran; sleep 9"]); t.pump(5); check("nor in a program that would stay", t.dead and not os.path.exists(f"{L}/ran"), t.text())
    t = Term([*MRG, "-o", "ExitOnForwardFailure=yes", "-R", "9040:localhost:1", "lab"]); t.pump(5); check("nor does a shell start", t.dead and "$" not in t.text() and ">" not in t.text() and "Could not request" in t.text(), t.text()); r = run([*SSH, "lab", f"{BIN['rust']} server ls"]); check("and none is left behind", r[0] == 0 and b"no sessions" in r[1].lower() + r[2].lower(), r)
    t = Term([*MRG, "-o", "ExitOnForwardFailure=yes", "-R", "9042:localhost:1", "lab", "echo here we go; read x; echo $x$x"]); t.pump(6, lambda: "here we go" in t.text()); t.write(b"ab\r"); check("but one does if all is well", t.pump(3, lambda: "abab" in t.text()), t.text())
    t = Term([*MRG, "-o", "ExitOnForwardFailure=yes", "-R", "9044:localhost:1", "lab", "stty -echo; head -c 400400 | wc -c"]); os.set_blocking(t.fd, False); d = (b"x" * 1000 + b"\n") * 400; at = 0; end = time.monotonic() + 8
    time.sleep(0.3)
    while at < len(d) and time.monotonic() < end:
        try: at += os.write(t.fd, d[at:at + 4096])
        except BlockingIOError: t.pump(0.01)
    check("even after a long paste", t.pump(8, lambda: "400400" in t.text()), (at, t.text()[-300:]))
    p = bg([*SSH, "lab", f"{BIN['rust']} server start --size 80x24 --ports 60001:60999 --term xterm --terminal --hold -- {b'sleep 9'.hex()}"]); p.stdout.readline(); r = run([*SSH, "lab", f"{BIN['rust']} server ls"]); p.kill(); check("nobody can attach before that", b"no sessions" in r[1], r)
    r = run([*MRG, "-o", "ExitOnForwardFailure=yes", "-R", "9043:localhost:1", "lab", "timeout 3 wc -c"], b"abc"); check("and a command gets its input", r[:2] == (0, b"3\n"), r)
    r = run([*MRG, "-o", "ExitOnForwardFailure=yes", "-R", "9041:localhost:1", "-L", "8041:localhost:1", "lab", "echo ran"]); check("but it does if all is well", r == (0, b"ran\n", b""), r)
    f = f"{L}/taken"; open(f, "w").write("mine"); r = run([*MRG, "-R", f"{f}:localhost:7100", "lab", "echo"]); check("a file in the way of -R stays", open(f).read() == "mine" and b"failed" in r[2], r)
    f = f"{L}/sock"; p = bg([*MRG, "-N", "-R", f"{f}:localhost:7100", "lab"]); until(lambda: os.path.exists(f)); os.unlink(f); open(f, "w").write("mine"); p.terminate(); p.wait(); time.sleep(1); check("so does one put there later", os.path.exists(f) and open(f).read() == "mine")
elif case == "ends":       # nothing is lost when one side is done before the other
    big = rnd.randbytes(6_000_000); md5 = hashlib.md5(big).hexdigest()
    open(f"{L}/sink.py", "w").write("""import socket,hashlib,time,sys
s=socket.socket(); s.setsockopt(1,2,1); s.bind(('127.0.0.1',7002)); s.listen(5); print('up',flush=True)
for i in range(4):
    c=s.accept()[0]; c.shutdown(1); h=hashlib.md5()
    while (d:=c.recv(65536)): h.update(d); time.sleep(0.005)
    open(sys.argv[1]+str(i),'w').write(h.hexdigest())
""")
    p = bg([*SSH, "lab", sys.executable, f"{L}/sink.py", f"{L}/sum"]); p.stdout.readline()
    got = lambda i: until(lambda: open(f"{L}/sum{i}").read(), 8)
    p = bg([*MRG, "-L", "8001:localhost:7002", "lab", "sleep 0.6"]); s = until(lambda: socket.create_connection(("127.0.0.1", 8001), 3)); check("the far side closes first", s.recv(9) == b""); time.sleep(1); s.sendall(big); s.close()
    check("an upload after the end of the command arrives", got(0) == md5); check("which then ends", p.wait(8) == 0)
    p = bg([*MRG, "-L", "8001:localhost:7002", "lab", "sleep 0.6; exit 255"]); s = until(lambda: socket.create_connection(("127.0.0.1", 8001), 3)); s.recv(9); time.sleep(1); s.sendall(big); s.close(); check("whatever the status of the command", got(1) == md5 and p.wait(8) == 255)
    p = subprocess.Popen([*MRG, "-W", "localhost:7002", "lab"], stdin=subprocess.PIPE, stdout=subprocess.PIPE); a = time.monotonic(); r = p.stdout.read(); check("-W passes on the end of the output", r == b"" and time.monotonic() - a < 5)
    try: p.stdin.write(big); p.stdin.close()
    except OSError as e: print(e)
    check("and still takes input", got(2) == md5); check("and ends", p.wait(8) == 0)
    far(7001); p = subprocess.Popen([*MRG, "-L", "8030:localhost:7001", "-W", "localhost:7001", "lab"], stdin=subprocess.PIPE, stdout=subprocess.PIPE); p.stdin.write(b"x"); p.stdin.flush(); r = p.stdout.read(1)
    check("-W forwards nothing else, as in ssh", r == b"X" and b":8030" not in run(["ss", "-Hltn"])[1], r); p.stdin.close(); p.wait(8)
    a, b = socket.socketpair(); a.settimeout(5); p = subprocess.Popen([*MRG, "-W", "localhost:7002", "lab"], stdin=b, stdout=b, stderr=subprocess.DEVNULL); r = until(lambda: a.recv(9) == b""); check("-W on a single socket, too", r); a.sendall(big); a.close(); check("with input after that", got(3) == md5 and p.wait(8) == 0); check("the socket is left as it was", b.getblocking() and not fcntl.fcntl(b, fcntl.F_GETFL) & os.O_NONBLOCK); b.close()
    a, b = socket.socketpair(); p = subprocess.Popen([*MRG, "-L", "8060:localhost:7001", "lab", "echo x; exec >&-; head -c 3000000 /dev/zero >&2"], stdin=subprocess.DEVNULL, stdout=b, stderr=b); r = until(lambda: talk(8060)); time.sleep(1); r = talk(8060); check("errors nobody reads do not stop a forwarding", r == b"HELLO<eof>", r)
    n = 0; a.settimeout(8)
    while n < 3000002: n += len(a.recv(1 << 16))
    check("and arrive in full", p.wait(8) == 0); check("with the socket as it was", not fcntl.fcntl(b, fcntl.F_GETFL) & os.O_NONBLOCK)
    same("-- before the host", ["--", "lab", "-x", "y"], norm=lambda r: r[0]); same("options of the command stay its own", ["--", "lab", "echo", "-T", "-n"])
    ok = 0
    for i in range(8):
        t = Term([*MRG, "lab", "echo quick; echo brown"]); t.write = lambda b: None; t.pump(8); ok += "quick\nbrown" in t.text()
    check("the output of a quick command at a terminal that answers nothing", ok == 8, ok)
    p = bg([*MRG, "-N", "-L", "8050:10.9.0.77:80", "-L", "8001:localhost:7001", "lab"]); until(lambda: talk(8001)); v = [socket.create_connection(("127.0.0.1", 8050), 3) for _ in range(700)]; time.sleep(1); r = p.poll(); [s.close() for s in v]
    check("700 connections that go nowhere do no harm", r is None and until(lambda: talk(8001), 8) == b"HELLO<eof>", r)
elif case == "x11":
    os.makedirs("/tmp/.X11-unix", exist_ok=True); n = 200 + os.getpid() % 500; sock = f"/tmp/.X11-unix/X{n}"; real = "ab" * 16; seen = []
    s = socket.socket(socket.AF_UNIX); s.bind(sock); s.listen(5)
    def loop():
        while True:
            c = s.accept()[0]; seen.append(c.recv(999)); c.sendall(b"display says hi"); c.close()
    threading.Thread(target=loop, daemon=True).start()
    e = dict(os.environ, DISPLAY=f":{n}", XAUTHORITY=f"{L}/xauth", HOME=H); run(["xauth", "add", f":{n}", "MIT-MAGIC-COOKIE-1", real], env=e)
    # A client that opens $DISPLAY with the cookie the far side was given.
    cl = """python3 -c "
import os,socket,subprocess,sys
d=os.environ['DISPLAY']; print(d); n=int(d.split(':')[1].split('.')[0]); l=subprocess.run(['xauth','list',d],capture_output=True,text=True).stdout.split()
c=bytes.fromhex(sys.argv[1] if len(sys.argv)>1 else l[2]); s=socket.create_connection(('localhost',6000+n),5)
s.sendall(b'l\\0\\x0b\\0\\0\\0\\x12\\0\\x10\\0\\0\\0MIT-MAGIC-COOKIE-1\\0\\0'+c); print(s.recv(99),c.hex())" """
    r = run([*MRG, "-Y", "lab", cl], env=e); check("-Y", b"display says hi" in r[1] and b"localhost:1" in r[1], r)
    check("the real cookie stays here", seen and seen[-1].endswith(bytes.fromhex(real)) and real.encode() not in r[1], seen)
    k = len(seen); r = run([*MRG, "-Y", "lab", cl + " " + "cd" * 16], env=e); check("a wrong cookie is refused", len(seen) == k and b"hi" not in r[1], r)
    r = run([*MRG, "lab", "echo \"[$DISPLAY]\""], env=e); check("not without -X", r[1] == b"[]\n", r)
    r = run([*MRG, "-X", "lab", "echo \"[$DISPLAY]\""], env=e); check("-X is refused where the display cannot restrict access", b"[]" in r[1] and b"-Y" in r[2], r)
    os.unlink(sock)
elif case == "plain":
    M = [BIN["rust"], "-F", f"{L}/ssh", "--remote", "no-such-mrg"]
    for i in (1, 2):
        a = time.monotonic(); r = run([*M, "lab", "echo out; echo err >&2; exit 6"]); check(f"falls back quietly ({time.monotonic() - a:.1f} s)", r == (6, b"out\n", b"err\n"), r)
    t = Term([*M, "-t", "lab", "bash --norc"]); t.wait_for("$", 6); check("says so at a terminal", "plain ssh" in t.text(), t.text()); t.close()
    r = run([BIN["rust"], "-F", f"{L}/ssh", "-G", "lab"]); check("-G", b"hostname 10.9.0.2" in r[1], r); r = run([BIN["rust"], "-V"]); check("-V", b"OpenSSH" in r[2], r)
    r = run([BIN["rust"], "-F", f"{L}/ssh", "-o", "Nonsense=1", "lab"]); check("ssh's own errors", r[0] == 255 and b"nonsense" in r[2].lower(), r)
    r = run([*MRG, "-o", "ConnectTimeout=2", "-p", "1", "lab", "true"]); check("no server", r[0] == 255 and b"refused" in r[2], r)
    r = run([BIN["rust"], "-F", f"{L}/ssh", "-oProxyCommand=true", "--", "-oProxyCommand=touch /tmp/pwned", "x"]); check("a host that looks like an option", r[0] == 255 and not os.path.exists("/tmp/pwned"), r)
elif case == "busy":       # a big copy must not get in the way of typing
    t = Term([*MRG, "--predict", "never", "-L", "8001:localhost:7001", "lab", "--", "bash", "--norc"]); far(7001); t.wait_for("$", 8); t.pump(0.5)
    def ping():
        v = []
        for i, c in enumerate("abcdefghijklmnop"):
            a = time.monotonic(); t.write(c.encode()); r = t.pump(3, lambda: t.text().rstrip().endswith("abcdefghijklmnop"[:i + 1])); v.append(((r or a + 3) - a) * 1000); t.pump(0.05)
        t.write(b"\x15"); t.pump(0.3); return sorted(v)[8]
    calm = ping(); stop = []
    def flood():
        while not stop: talk(8001, big)
    big = rnd.randbytes(2_000_000); th = threading.Thread(target=flood, daemon=True); th.start(); t.pump(1.5); busy = ping(); stop.append(1)
    check(f"echo takes {calm:.0f} ms alone, {busy:.0f} ms during a copy", busy < calm + 60)
elif case == "outage":     # the hook drops everything from 4 s to 12 s
    p = bg([*MRG, "lab", "sh -c 'for i in $(seq 1 30); do echo $i; sleep 0.4; done'"]); out = p.stdout.read(); rc = p.wait(20); check("a command survives 8 s without network", rc == 0 and out.split() == [b"%d" % i for i in range(1, 31)], (rc, out))
elif case == "silence":    # the hook drops everything from 4 s to 40 s
    T0 = time.monotonic(); p = bg([*MRG, "lab", "sleep 5; seq 200000"]); q = Term([*MRG, "lab", "--", "sh", "-c", "sleep 5; echo all done"])
    t = Term(["sh", "-c", f"{MRG[0]} -t lab 'stty raw -echo; echo go; head -c 8000000 | md5sum' | cat"]); t.pump(8, lambda: "go" in t.text()); os.set_blocking(t.fd, False); d = b"0123456789" * 800000; at = 0; time.sleep(max(0, 5 - (time.monotonic() - T0))); end = time.monotonic() + 45
    while at < len(d) and time.monotonic() < end:
        try: at += os.write(t.fd, d[at:at + 4096])
        except BlockingIOError: t.pump(0.01)
    want = hashlib.md5(d).hexdigest(); t.pump(53 - (time.monotonic() - T0), lambda: want in t.text()); check("a long paste, meanwhile, into -t with redirected output", want in t.text(), (at, t.text())); t.close()
    out = p.communicate()[0]; check("a command that ends during 36 s without network", p.wait(5) == 0 and out == b"".join(b"%d\n" % i for i in range(1, 200001)), (p.returncode, len(out)))
    q.pump(4); check("and one at a terminal", q.dead and "all done" in q.text(), q.text())
elif case == "goodbye":    # the server must learn that we are done, whichever way we talked to it
    left = lambda: run([*SSH, "lab", "pgrep -fc '[m]rg server start'"])[1].strip()
    for how in ([], ["--via", "ssh"], ["--via", "udp"]):
        rc = []
        for k in range(3):
            v = [bg([*MRG, *how, "lab", f"true {i}"]) for i in range(8)]; rc += [p.wait(20) for p in v]
        n = until(lambda: left() == b"0", 4); check(f"nothing is left on the server after 24 commands {' '.join(how)}", n and not any(rc), (left(), rc))
        run([*SSH, "lab", "pkill -f '[m]rg server start'"])
    check("nor here", until(lambda: run(["pgrep", "-f", "BatchMode|mrg relay|mrg server"])[1] == b"", 4), run(["pgrep", "-af", "mrg"]))
    r = [run(["timeout", "--preserve-status", "2", *t, "-N", "lab"])[0] for t in (SSH, MRG)]; check("-N ends with the same status when stopped", r[0] == r[1], r)
elif case == "noudp":      # the hook blocks UDP
    a = time.monotonic(); r = run([*MRG, "lab", "echo hi"]); check(f"a command without UDP ({time.monotonic() - a:.1f} s)", r[1] == b"hi\n", r)
    data = rnd.randbytes(2_000_000); r = run([*MRG, "lab", "cat"], data); check("2 MB there and back", r[1] == data, (r[0], len(r[1]), r[2]))
for p in PROCS: p.kill()
sys.exit(bool(fails))
