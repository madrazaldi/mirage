import json,sys,pyte,re
ev=json.load(open(sys.argv[1])); lim=int(sys.argv[2]) if len(sys.argv)>2 else 8
i0=next(i for i,e in enumerate(ev) if e[1]=='i')
s=pyte.Screen(100,30); st=pyte.ByteStream(s)
clean=lambda d: re.sub(rb'\x1b\[[<>=][0-9;]*[a-zA-Z]|\x1b[_P].*?\x1b\\',b'',d,flags=re.S)
pre=b''.join(e[2].encode('latin1') for e in ev[:i0]); st.feed(clean(pre))
print('startup bytes',len(pre)); print('\n'.join('|'+l.rstrip() for l in s.display if l.strip())); print('cursor',s.cursor.y,s.cursor.x,'hidden',s.cursor.hidden)
print('modes at start:',sorted(set(re.findall(rb'\x1b\[[<>=?][0-9;]*[a-zA-Z]',pre))))
n=0
for t,k,d in ev[i0:]:
    if k=='i':
        n+=1; ti=t
        if n>lim: break
        print('--- key',repr(d))
    else:
        print('  +%.1fms %d bytes'%((t-ti)*1e3,len(d)),repr(d.encode('latin1'))[:420])
