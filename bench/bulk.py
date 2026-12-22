"""usage (inside lab.sh): bulk.py TOOL FILE OUT.json
Prints a file through a session: time, bytes on the wire, CPU and memory at both ends."""
import json, sys
from term import *
tool, path, out = sys.argv[1:4]
t = connect(tool, [f"sleep 1; cat {path}; echo; echo ALL-DONE; sleep 1.2"] if tool in ("rust", "ssh") else ["sh", "-c", f"'sleep 1; cat {path}; echo; echo ALL-DONE; sleep 1.2'"], emulate=False)
a = t.pump(20, lambda: t.raw > 300); b0 = traffic(); r0 = 0
end = t.pump(50, lambda: b"ALL-DONE" in t.keep[-6000:])
b1 = traffic()
HZ = os.sysconf("SC_CLK_TCK")
def usage(names):
    cpu = rss = 0
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                s = open(f"/proc/{p}/stat").read(); n = s[s.index("(") + 1:s.rindex(")")]; f = s[s.rindex(")") + 2:].split()
                if n in names: cpu += (int(f[11]) + int(f[12])) / HZ; rss = max(rss, int(re.search(r"VmHWM:\s+(\d+)", open(f"/proc/{p}/status").read())[1]))
            except (OSError, TypeError): pass
    return cpu, rss / 1024
f = open(f"/proc/{t.pid}/stat").read().rsplit(")", 1)[1].split(); ccpu = (int(f[11]) + int(f[12])) / HZ
crss = int(re.search(r"VmHWM:\s+(\d+)", open(f"/proc/{t.pid}/status").read())[1]) / 1024
tot, _ = usage({"mirage", "ssh", "sshd", "sshd-session", "mosh-server", "mosh-client"})
_, srss = usage({"mosh-server"} if tool == "mosh" else {"sshd-session"} if tool == "ssh" else {"mirage"})
res = dict(tool=tool, seconds=round(end - a, 2) if end else None, wire=sum(b1) - sum(b0), shown=t.raw - r0, size=os.path.getsize(path), client_cpu=ccpu, total_cpu=round(tot, 2), client_mb=round(crss, 1), server_mb=round(srss, 1))
json.dump(res, open(out, "w")); print(json.dumps(res)); t.close()
