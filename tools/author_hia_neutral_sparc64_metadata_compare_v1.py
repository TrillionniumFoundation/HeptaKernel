#!/usr/bin/env python3
"""Exact header/section-table equality only for two prior neutral SPARC64 shapes."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/"src/hia_neutral_sparc64_metadata_compare_v1.hepta"
SHAPES={
 0:(632,248,6,4,[(0,)*10,(1,1,6,0,64,16,0,0,4,0),(7,2,0,0,80,72,3,1,8,24),(15,3,0,0,152,43,0,0,1,0),(23,3,0,0,195,49,0,0,1,0),(33,1,0,0,244,0,0,0,1,0)]),
 1:(752,304,7,5,[(0,)*10,(1,1,6,0,64,28,0,0,4,0),(7,4,64,0,96,24,3,1,8,24),(18,2,0,0,120,72,4,1,8,24),(26,3,0,0,192,48,0,0,1,0),(34,3,0,0,240,60,0,0,1,0),(44,1,0,0,300,0,0,0,1,0)])}
def structure(mode):
 size,shoff,n,shstr,rows=SHAPES[mode];b=bytearray(size);b[:16]=b"\x7fELF\x02\x02\x01"+bytes(9)
 struct.pack_into(">HHIQQQIHHHHHH",b,16,1,43,1,0,0,shoff,2,64,0,0,64,n,shstr)
 for i,row in enumerate(rows):struct.pack_into(">IIQQQQIIQQ",b,shoff+i*64,*row)
 return b
def author():
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_sparc64_metadata_compare_v1)
fn native_hia_neutral_sparc64_metadata_compare_v1(mode:u64,input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(mode:u64,input:readbuf)
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  m0:bool = compare.eq(mode,zero)
  m1:bool = compare.eq(mode,one)
  branch m0 check0(input) choose1(input,m1)
block choose1(ci:readbuf,cm:bool)
  branch cm check1(ci) invalid()
block check0(i0:readbuf)
  n0:usize = const() {"value":632}
  l0:usize = buffer.len(i0)
  ok0:bool = compare.eq(n0,l0)
  branch ok0 shape0(i0) invalid()
block check1(i1:readbuf)
  n1:usize = const() {"value":752}
  l1:usize = buffer.len(i1)
  ok1:bool = compare.eq(n1,l1)
  branch ok1 shape1(i1) invalid()
block shape0(a0:readbuf)
  b0:bool = call(a0) {"function":"match0"}
  branch b0 yes() no()
block shape1(a1:readbuf)
  b1:bool = call(a1) {"function":"match1"}
  branch b1 yes() no()
block yes()
  y:u64 = const() {"value":0}
  ret(y)
block no()
  n:u64 = const() {"value":1}
  ret(n)
block invalid()
  bad:u64 = const() {"value":2}
  ret(bad)
end
'''
 for mode,(size,off,n,_,_) in SHAPES.items():
  b=structure(mode);groups=[0]+[off+64*i for i in range(n)]
  s+=f'fn match{mode}(input:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(input:readbuf)\n'
  for i in range(len(groups)):
   s+=f'  g{i}:bool = call(input) {{"function":"group{mode}_{i}"}}\n'
   if i==1:s+='  r1:bool = bool.and(g0,g1)\n'
   elif i>1:s+=f'  r{i}:bool = bool.and(r{i-1},g{i})\n'
  s+=f'  ret(r{len(groups)-1})\nend\n'
  for i,start in enumerate(groups):
   s+=f'fn group{mode}_{i}(input:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(input:readbuf)\n'
   constants={}
   for j in range(8):
    offj=start+8*j;v=int.from_bytes(b[offj:offj+8],"little")
    s+=f'  o{j}:u64 = const() {{"value":{offj}}}\n'
    if v not in constants:
     constants[v]=f"w{j}";s+=f'  w{j}:u64 = const() {{"value":{v}}}\n'
    s+=f'  t{j}:bool = call(input,o{j},{constants[v]}) {{"function":"word_equal"}}\n'
    if j==1:s+='  a1:bool = bool.and(t0,t1)\n'
    elif j>1:s+=f'  a{j}:bool = bool.and(a{j-1},t{j})\n'
   s+='  ret(a7)\nend\n'
 s+='''fn word_equal(input:readbuf,offset:u64,expected:u64) -> (bool) effects(read,trap) entry(start)
block start(input:readbuf,offset:u64,expected:u64)
  z:u64 = const() {"value":0}
  jump loop(input,offset,expected,z)
block loop(li:readbuf,lo:u64,lw:u64,lj:u64)
  want:u8 = int.cast(lw) {"mode":"wrap"}
  lidx:usize = int.cast(lo) {"mode":"wrap"}
  seen:u8 = buffer.load(li,lidx)
  equal:bool = compare.eq(seen,want)
  branch equal next(li,lo,lw,lj) no()
block next(ni:readbuf,noff:u64,nw:u64,nj:u64)
  n1:u64 = const() {"value":1}
  n8:u64 = const() {"value":8}
  nn:u64 = int.add.wrap(nj,n1)
  nextoff:u64 = int.add.wrap(noff,n1)
  nextword:u64 = int.shr.checked(nw,n8)
  more:bool = compare.lt(nn,n8)
  branch more loop(ni,nextoff,nextword,nn) yes()
block yes()
  y:bool = const() {"value":true}
  ret(y)
block no()
  n:bool = const() {"value":false}
  ret(n)
end
'''
 return s.encode()
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
