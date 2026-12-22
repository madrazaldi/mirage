"""usage (inside lab.sh): typing.py TOOL APP OUT.json [SEED]
Types prose at a human pace and times when each character is visible on screen."""
import json, random, sys
from term import *
tool, app, out = sys.argv[1:4]
random.seed(int(sys.argv[4]) if len(sys.argv) > 4 else 1)
S = os.environ.get("REAL_SANDBOX") or f"{TOOLS}/sandbox"
APPS = {"bash": (["bash", "--norc"], "$"), "claude": ([f"{S}/run-claude"], "❯"), "codex": ([f"{S}/run-codex"], "›"),
        "stream": (["python3", f"{ROOT}/bench/fakeagent.py"], "❯")}
cmd, ready = APPS[app]
stats = out + ".stats"
b0 = traffic()
t0 = time.monotonic()
t = connect(tool, cmd, [] if tool in ("ssh", "mosh") else ["--stats", stats])
if not t.wait_for(ready, 30):
    print(tool, app, "did not start:\n", t.text()); sys.exit(1)
start = time.monotonic() - t0
t.pump(5 if app != "bash" else 1.5)
b1 = traffic()
bursts = ["please refactor the parser", " and adn\bd tests for", " edge cases\b\b\b\b\bcases ok"]
if app == "bash":
    bursts[0] = "echo " + bursts[0]
typed, sent, seen, wrong, shots = "", [], {}, 0, 0
def check(now):
    global wrong
    txt = t.text().replace('\xa0', ' ')
    # Longest visible prefix of what has been typed (trailing spaces cannot be seen).
    for i in range(len(sent) - 1, -1, -1):
        if i in seen: break
        s = sent[i][1]
        # Anchor at the prompt so that letters elsewhere on screen do not count.
        if s.rstrip() == s and f"{ready} {s}" in txt and (not sent[i][2] or f"{ready} {s}{sent[i][3]}" not in txt):
            for j in range(i, -1, -1):
                if j in seen: break
                seen[j] = now
            break
def run(dur):
    end = time.monotonic() + dur
    while time.monotonic() < end and not t.dead:
        r = t.pump(end - time.monotonic(), lambda: True)
        if r: check(r)
for b in bursts:
    for ch in b:
        was = typed
        typed = typed[:-1] if ch == "\b" else typed + ch
        sent.append((time.monotonic(), typed, ch == "\b", was[-1:] if ch == "\b" else ""))
        t.write(b"\x7f" if ch == "\b" else ch.encode())
        run(random.uniform(0.07, 0.19))
    run(0.8)
run(1.0)
b2 = traffic()
ok = typed in t.text()
lat = [round((seen[i] - s[0]) * 1e3, 1) if i in seen else None for i, s in enumerate(sent) if not s[1].endswith(" ")]
v = sorted(x if x is not None else 9999 for x in lat)
res = dict(tool=tool, app=app, start=round(start, 2), p50=v[len(v) // 2], p90=v[int(len(v) * .9)], max=v[-1], mean=round(sum(v) / len(v), 1), final_ok=ok, keys=len(sent),
           bytes_per_key=round((sum(b2) - sum(b1)) / len(sent)), startup_bytes=sum(b1) - sum(b0), lat=lat)
if not ok or None in lat: open(out + ".screen", "w").write(t.text() + f"\ncursor {t.screen.cursor.y},{t.screen.cursor.x} hidden={t.screen.cursor.hidden}\n"); print("see", out + ".screen")
if app == "stream":  # how much of the streamed answer can still be scrolled back to?
    t.pump(0.5); t.write(b"\x04"); t.pump(1.0)
    all_ = ["".join(l[c].data for c in range(30)) for l in t.screen.history.top] + t.screen.display
    ns = {int(m[1]) for l in all_ if (m := re.search(r"answer line (\d+):", l))}
    res["scrollback"] = round(100 * len(ns) / max(ns))
t.close(); time.sleep(0.6)
try: res["stats"] = json.load(open(stats))
except OSError: pass
json.dump(res, open(out, "w"))
print(f"{tool:10} {app:7} p50 {res['p50']:6.1f}  p90 {res['p90']:6.1f}  max {res['max']:6.1f} ms  {res['bytes_per_key']:5} B/key  startup {res['startup_bytes']/1024:6.1f} KiB  final {'ok' if ok else 'WRONG'}", res.get("stats", {}).get("wrong", ""), f"scrollback kept {res['scrollback']}%" if "scrollback" in res else "")
