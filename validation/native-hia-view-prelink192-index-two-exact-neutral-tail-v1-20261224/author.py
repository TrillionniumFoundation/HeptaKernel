#!/usr/bin/env python3
"""Exact already-qualified two-object matcher, transferred into neutral indexed192 only."""
import hashlib,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
BASE=ROOT/'src/hia_view_prelink192_index.hepta';MATCH=ROOT/'src/hia_view_prelink32_two_exact_neutral_tail.hepta'
BASE_SHA='a25aaf971b7be2521f2d3e98815b7c1e1e3cbaa766262882e81441fd1241bdff'
MATCH_SHA='f0b224f3c486685121d93a7d254c4eaf941074d66bde9532e5538bebe38e9bd5'
def sha(b):return hashlib.sha256(b).hexdigest()
def rename(s):
 # Only function declarations and call targets; add one to prior matcher
 # f19..f47 because indexed192 already uses f19. Base f2/f3/f12 untouched.
 return re.sub(r'(?<=fn f)\d+|(?<="function":"f)\d+',lambda m:str(int(m[0])+1) if int(m[0])>=19 else m[0],s)
def source():
 a=BASE.read_bytes();b=MATCH.read_bytes();assert sha(a)==BASE_SHA and sha(b)==MATCH_SHA
 s=a.decode();m=b.decode()
 f0=s.index('fn f12(');f1=s.index('fn f13(',f0);f=s[f0:f1]
 t0=m.index('fn f12(');t1=m.index('fn f13(',t0);t=m[t0:t1]
 old='  branch v237 b21(v218,v219,v220,v221,v223,v224,v237) b20(v218,v219,v220,v221,v223,v224)\n'
 new='  branch v237 b31(v218,v219,v220,v221,v223,v224,v235,v237) b20(v218,v219,v220,v221,v223,v224)\n'
 assert f.count(old)==1 and t.count(new)==1 and f.endswith('end\n')
 ext=t[t.index('block b31('):-4]
 # Extension must access no record-pool, topology or index-region constants:
 # only already bounded row size/start, opcode/offset/byte match.
 assert ext.count('"function":"f3"')==4 and ext.count('"function":"f19"')==1 and ext.count('"function":"f27"')==1
 assert '40960' not in ext and '8192' not in ext and '112736' not in ext
 g=f.replace(old,new)[:-4]+rename(ext)+'end\n'
 helpers=m[m.index('fn f19('):];newhelpers=rename(helpers)
 assert re.findall(r'^fn f(\d+)\(',helpers,re.M)==[str(i) for i in range(19,47)]
 assert re.findall(r'^fn f(\d+)\(',newhelpers,re.M)==[str(i) for i in range(20,48)]
 # Reverse the function-only renaming and check exact previous helper bytes.
 rev=lambda x:re.sub(r'(?<=fn f)\d+|(?<="function":"f)\d+',lambda z:str(int(z[0])-1) if int(z[0])>=20 else z[0],x)
 assert rev(newhelpers)==helpers and rev(rename(ext))==ext
 out=s[:f0]+g+s[f1:]+newhelpers
 assert out[:f0]==s[:f0] and out[f0+len(g):f0+len(g)+len(s[f1:])]==s[f1:]
 return out.encode()
if __name__=='__main__':
 p=Path(sys.argv[1]);assert not p.exists();p.write_bytes(source());print(sha(source()))
