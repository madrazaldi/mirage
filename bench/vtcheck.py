"""Compares the terminal model with pyte on recorded programs."""
import subprocess, sys, pyte
from term import UNSUPPORTED
for f in sys.argv[2:]:
    d=open(f,'rb').read()[:400000]
    s=pyte.Screen(100,30); s.set_mode(pyte.modes.DECAWM); st=pyte.ByteStream(s); st.feed(UNSUPPORTED.sub(b'',d))
    o=subprocess.run([sys.argv[1],'__vt',f if len(d)<400000 else '/dev/stdin','100','30'],input=None if len(d)<400000 else d,capture_output=True).stdout.decode('utf8','replace').split('\n')
    bad=[(i,a.rstrip(),b) for i,(a,b) in enumerate(zip(s.display,o)) if a.rstrip()!=b]
    print(f.split('/')[-1],'rows differing:',len(bad),bad[:2], 'pyte cursor',s.cursor.y,min(s.cursor.x,99),'|',[l for l in o if l.startswith('cursor')][:1])
