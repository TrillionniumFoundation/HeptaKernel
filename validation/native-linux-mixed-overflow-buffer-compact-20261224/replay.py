#!/usr/bin/env python3
"""Fixed original mixed integer overflow test, isolated alternative packet body."""
import hashlib,pathlib,sys
P=pathlib.Path
original=P(sys.argv.pop(1)).resolve()
candidate=P(sys.argv.pop(1)).resolve()
corpus=P(sys.argv.pop(1)).resolve()
raw=original.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='f20b77e24784f377a34b0349db1ea4d156d5124cfae5ff21c266e3b4d27bb631'
s=raw.decode()
def patch(a,b):
 global s
 assert s.count(a)==1,a
 s=s.replace(a,b)
patch("SRC=ROOT/'src/linux_mixed_integer_overflow_values_v1.hepta'", "SRC=Path("+repr(str(candidate))+")")
patch("assert s.read_bytes()==s2.read_bytes()", "assert s.read_bytes()==s2.read_bytes()\n        old=td/'historical.o';make_obj(compiler,(ROOT/'src/linux_mixed_integer_overflow_values_v1.hepta').read_bytes(),old)\n        assert sha(old.read_bytes())==OLDOBJ\n        fs.append(link(td/'historical.so',p,old))")
patch("OLDOBJ","'6c301ab581e7623594424ceebec608d2cda17638d791653e3cfdfa9c93a7e5e2'")
if corpus.exists():
 assert corpus.stat().st_size==847360*64
 h=hashlib.sha256()
 with corpus.open("rb") as f:
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 assert h.hexdigest()=="a465a519c3f71ff17d58ddb255a63a839db24513d6690287a805a32b8ffeed88"
 target="/dev/null"
 mode="wb"
else:
 target=str(corpus)
 mode="xb"
patch("digest=hashlib.sha256();i=0","digest=hashlib.sha256();i=0; corpus=open("+repr(target)+","+repr(mode)+")")
patch("i+=1;digest.update(struct.pack('<8Q',*row,*want[1]))","i+=1;frame=struct.pack('<8Q',*row,*want[1]);digest.update(frame);corpus.write(frame)")
patch("witness=(0,3,7,3,0,U64)","corpus.close()\n        witness=(0,3,7,3,0,U64)")
patch("carry:bool = compare.lt(sum,sua)","carry:bool = compare.lt(yr,ya)")
patch("carry:bool = compare.lt(sua,sum)","carry:bool = compare.lt(ya,yr)")
patch("maxpos:u64 = int.sub.wrap(bit,one)","r:i64 = int.shr.checked(si,is)")
patch("maxpos:u64 = int.add.wrap(bit,one)","r:i64 = int.shl.checked(si,is)")
patch("sign_over:bool = bool.and(unsigned_neg,nonzero)","highbad:bool = compare.ne(ah,want)")
patch("sign_over:bool = bool.and(unsigned_neg,hnon)","highbad:bool = compare.eq(ah,want)")
patch("below:bool = compare.lt(shb,w)","valid:bool = compare.lt(sb,width)")
patch("below:bool = compare.le(shb,w)","valid:bool = compare.le(sb,width)")
patch("extended:u64 = bit.or(nl,upper)","  ret(t)\\nblock unsignedroute")
patch("extended:u64 = bit.and(nl,upper)","  ret(sh)\\nblock unsignedroute")
sys.path.insert(0,str(original.parent))
exec(compile(s,str(original),'exec'),{'__file__':str(original),'__name__':'__main__'})
