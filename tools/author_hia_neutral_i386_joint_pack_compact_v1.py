#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One structural flattening of joint neutral object shape checks, same fixed shape authority."""
import argparse,hashlib
from pathlib import Path
from author_hia_neutral_i386_joint_pack_v1 import author as original
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_joint_pack_compact_v1.hepta'
def author():
 s=original().decode().replace('native_hia_neutral_i386_joint_pack_v1','native_hia_neutral_i386_joint_pack_compact_v1')
 a=s.index('block ops(');b=s.index('block pack(',a)
 t='''
block ops(ci:readbuf,co:mutbuf)
  at:usize = const() {"value":96}
  tag:u8 = buffer.load(ci,at)
  add:u8 = const() {"value":5}
  xor:u8 = const() {"value":53}
  oa:bool = compare.eq(tag,add)
  ob:bool = compare.eq(tag,xor)
  ook:bool = bool.or(oa,ob)
  branch ook binary(ci,co) bad()
block binary(bi:readbuf,bo:mutbuf)
  at2:u64 = const() {"value":532}
  word:u64 = call(bi,at2) {"function":"read8"}
  val:u64 = call(word) {"function":"check_binary"}
  bz:u64 = const() {"value":0}
  bgood:bool = compare.eq(val,bz)
  branch bgood chains(bi,bo) bad()
block chains(chi:readbuf,cho:mutbuf)
'''
 for i,(lo,hi) in enumerate([(968,1048),(1487,1527),(1528,1568),(2011,2051)]):
  t+=f'  lo{i}:u64 = const() {{"value":{lo}}}\n  hi{i}:u64 = const() {{"value":{hi}}}\n  ch{i}:u64 = call(chi,lo{i},hi{i}) {{"function":"validate_chain"}}\n'
 t+='''  rx:u64 = bit.or(ch0,ch1)
  ry:u64 = bit.or(ch2,ch3)
  rall:u64 = bit.or(rx,ry)
  rz:u64 = const() {"value":0}
  rok:bool = compare.eq(rall,rz)
  branch rok pack(chi,cho) bad()
'''
 s=s[:a]+t.lstrip()+s[b:]
 a=s.index('fn validate_ops(');b=s.index('fn check_binary(',a);s=s[:a]+s[b:]
 a=s.index('fn validate_chain(');b=s.index('fn copy_range(',a)
 t='''fn validate_chain(input:readbuf,startat:u64,stop:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,startat:u64,stop:u64)
  z:u64 = const() {"value":0}
  jump slot(input,startat,stop,z)
block slot(si:readbuf,sj:u64,se:u64,st:u64)
  idx:usize = int.cast(sj) {"mode":"wrap"}
  tag:u8 = buffer.load(si,idx)
  nop:u8 = const() {"value":144}
  is_nop:bool = compare.eq(tag,nop)
  branch is_nop nop_slot(si,sj,se) active(si,sj,se,st,tag)
block nop_slot(ni:readbuf,nj:u64,ne:u64)
  n1:u64 = const() {"value":1}
  n2:u64 = const() {"value":2}
  n3:u64 = const() {"value":3}
  n4:u64 = const() {"value":4}
  n144:u8 = const() {"value":144}
  np1:u64 = int.add.wrap(nj,n1)
  np2:u64 = int.add.wrap(nj,n2)
  np3:u64 = int.add.wrap(nj,n3)
  np4:u64 = int.add.wrap(nj,n4)
  a1:usize = int.cast(np1) {"mode":"wrap"}
  a2:usize = int.cast(np2) {"mode":"wrap"}
  a3:usize = int.cast(np3) {"mode":"wrap"}
  a4:usize = int.cast(np4) {"mode":"wrap"}
  nbyte1:u8 = buffer.load(ni,a1)
  nbyte2:u8 = buffer.load(ni,a2)
  nbyte3:u8 = buffer.load(ni,a3)
  nbyte4:u8 = buffer.load(ni,a4)
  eq1:bool = compare.eq(nbyte1,n144)
  eq2:bool = compare.eq(nbyte2,n144)
  eq3:bool = compare.eq(nbyte3,n144)
  eq4:bool = compare.eq(nbyte4,n144)
  first:bool = bool.and(eq1,eq2)
  second:bool = bool.and(eq3,eq4)
  ok:bool = bool.and(first,second)
  branch ok advance(ni,nj,ne,n1) bad()
block active(ai:readbuf,aj:u64,ae:u64,atail:u64,av:u8)
  z0:u64 = const() {"value":0}
  five:u8 = const() {"value":5}
  fiftythree:u8 = const() {"value":53}
  thirtyseven:u8 = const() {"value":37}
  thirteen:u8 = const() {"value":13}
  fortyfive:u8 = const() {"value":45}
  tailok:bool = compare.eq(atail,z0)
  a:bool = compare.eq(av,five)
  b:bool = compare.eq(av,fiftythree)
  c:bool = compare.eq(av,thirtyseven)
  d:bool = compare.eq(av,thirteen)
  e:bool = compare.eq(av,fortyfive)
  ab:bool = bool.or(a,b)
  cd:bool = bool.or(c,d)
  abcd:bool = bool.or(ab,cd)
  allowed:bool = bool.or(abcd,e)
  valid:bool = bool.and(tailok,allowed)
  branch valid advance(ai,aj,ae,atail) bad()
block advance(xi:readbuf,xj:u64,xe:u64,xt:u64)
  five2:u64 = const() {"value":5}
  next:u64 = int.add.wrap(xj,five2)
  more:bool = compare.lt(next,xe)
  branch more slot(xi,next,xe,xt) good()
block good()
  yes:u64 = const() {"value":0}
  ret(yes)
block bad()
  no:u64 = const() {"value":1}
  ret(no)
end
'''
 return (s[:a]+t+s[b:]).encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
