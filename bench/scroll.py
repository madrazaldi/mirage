"""usage (inside lab.sh): scroll.py TOOL OUT.json   Prints 2000 lines; counts what a real terminal could scroll back to."""
import json, sys
from term import *
t = connect(sys.argv[1], ["seq -f row-%g-end 1 2000; sleep 1"] if sys.argv[1] != "mosh" else ["sh", "-c", "'seq -f row-%g-end 1 2000; sleep 1'"], emulate=False)
t.pump(6); d = t.keep; alt = d.find(b"\x1b[?1049h"); first = d.find(b"row-")
n = len(set(re.findall(rb"row-\d+-end", d)))
json.dump(dict(tool=sys.argv[1], lines=n, alt=0 <= alt), open(sys.argv[2], "w")); print(sys.argv[1], "lines received", n, "of 2000; on alternate screen (no scrollback):", 0 <= alt); t.close()
