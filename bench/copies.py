"""usage (inside lab.sh): copies.py FILE...
Sends each file through ssh and mrg into a pipe: time, bytes on the wire, CPU at both ends."""
import json, resource, sys
from term import *
L = os.environ["LAB"]
T = {"ssh": ["ssh", "-F", f"{L}/ssh"], "ssh -C": ["ssh", "-C", "-F", f"{L}/ssh"], "mrg": [BIN["rust"], "-F", f"{L}/ssh", "--remote", BIN["rust"]]}
def cpu():
    """All CPU time used in this lab's process namespace so far, in seconds."""
    n = 0
    for p in os.listdir("/proc"):
        if p.isdigit():
            try: n += int(open(f"/proc/{p}/schedstat").read().split()[0]) / 1e9
            except OSError: pass
    r = resource.getrusage(resource.RUSAGE_CHILDREN); return n + r.ru_utime + r.ru_stime
v = []
for tool, argv in T.items():
    a = time.monotonic(); subprocess.run([*argv, "lab", "true"], check=True, stdin=subprocess.DEVNULL); v.append(dict(tool=tool, file="(nothing)", seconds=round(time.monotonic() - a, 3)))
for f in sys.argv[1:]:
    for tool, argv in T.items():
        b = traffic(); a = time.monotonic()
        with open(os.devnull, "wb") as null:
            p = subprocess.Popen([*argv, "lab", f"cat {f}"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE); n = 0
            while (d := p.stdout.read1(1 << 20)): n += len(d)
        p.wait(); s = time.monotonic() - a
        v.append(dict(tool=tool, file=os.path.basename(f), size=n, seconds=round(s, 2), wire=round((sum(traffic()) - sum(b)) / 1e6, 1), ok=n == os.path.getsize(f)))
for x in v: print(json.dumps(x), flush=True)
