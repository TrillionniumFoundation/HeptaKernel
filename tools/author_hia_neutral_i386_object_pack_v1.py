#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact host-pinned neutral ELF32 object shape comparison and link-input packing."""
import argparse,hashlib
from pathlib import Path
from author_hia_neutral_i386_image_v1 import author as fixed_image
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_object_pack_v1.hepta'
def author():
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_i386_object_pack_v1)
fn native_hia_neutral_i386_object_pack_v1(input:readbuf,reference:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,reference:readbuf,out:mutbuf)
  need:usize = const() {"value":2288}
  packed:usize = const() {"value":408}
  il:usize = buffer.len(input)
  rl:usize = buffer.len(reference)
  ol:usize = buffer.len(out)
  a:bool = compare.eq(il,need)
  b:bool = compare.eq(rl,need)
  c:bool = compare.eq(ol,packed)
  ab:bool = bool.and(a,b)
  ok:bool = bool.and(ab,c)
  branch ok validate(input,reference,out) bad()
block validate(vi:readbuf,vr:readbuf,vo:mutbuf)
  fixed:u64 = call(vi,vr) {"function":"validate_fixed"}
  zero:u64 = const() {"value":0}
  match:bool = compare.eq(fixed,zero)
  branch match chain(vi,vo) bad()
block chain(ci:readbuf,co:mutbuf)
  check:u64 = call(ci) {"function":"validate_chain"}
  cz:u64 = const() {"value":0}
  valid:bool = compare.eq(check,cz)
  branch valid pack(ci,co) bad()
block pack(pi:readbuf,po:mutbuf)
'''
 def pack(src,dst,n):return src+(dst<<16)+(n<<32)
 for i,(src,dst,n) in enumerate([(0,0,20),(84,20,21),(636,41,85),(1144,126,26),(1688,152,256)]):
  s+=f'  plan{i}:u64 = const() {{"value":{pack(src,dst,n)}}}\n  cp{i}:u64 = call(pi,po,plan{i}) {{"function":"copy_range"}}\n'
 s+='''  result:u64 = const() {"value":408}
  ret(result)
block bad()
  err:u64 = const() {"value":9223372036854775808}
  ret(err)
end
fn validate_fixed(input:readbuf,reference:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,reference:readbuf)
  startat:u64 = const() {"value":20}
  jump loop(input,reference,startat)
block loop(li:readbuf,lr:readbuf,lj:u64)
  a100:u64 = const() {"value":100}
  a104:u64 = const() {"value":104}
  a640:u64 = const() {"value":640}
  a720:u64 = const() {"value":720}
  a1688:u64 = const() {"value":1688}
  a1944:u64 = const() {"value":1944}
  c2:bool = compare.lt(lj,a104)
  nc1:bool = compare.ge(lj,a100)
  callimm:bool = bool.and(nc1,c2)
  h2:bool = compare.lt(lj,a720)
  nh1:bool = compare.ge(lj,a640)
  chainbytes:bool = bool.and(nh1,h2)
  d2:bool = compare.lt(lj,a1944)
  nd1:bool = compare.ge(lj,a1688)
  datab:bool = bool.and(nd1,d2)
  x:bool = bool.or(callimm,chainbytes)
  skip:bool = bool.or(x,datab)
  branch skip advance(li,lr,lj) compare(li,lr,lj)
block compare(ci:readbuf,cr:readbuf,cj:u64)
  idx:usize = int.cast(cj) {"mode":"wrap"}
  a:u8 = buffer.load(ci,idx)
  b:u8 = buffer.load(cr,idx)
  eq:bool = compare.eq(a,b)
  branch eq advance(ci,cr,cj) bad()
block advance(ai:readbuf,ar:readbuf,aj:u64)
  one:u64 = const() {"value":1}
  end:u64 = const() {"value":2288}
  next:u64 = int.add.wrap(aj,one)
  more:bool = compare.lt(next,end)
  branch more loop(ai,ar,next) good()
block good()
  yes:u64 = const() {"value":0}
  ret(yes)
block bad()
  no:u64 = const() {"value":1}
  ret(no)
end
fn validate_chain(input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf)
  at:u64 = const() {"value":640}
  z:u64 = const() {"value":0}
  jump slot(input,at,z)
block slot(si:readbuf,sj:u64,st:u64)
  idx:usize = int.cast(sj) {"mode":"wrap"}
  tag:u8 = buffer.load(si,idx)
  nop:u8 = const() {"value":144}
  is_nop:bool = compare.eq(tag,nop)
  branch is_nop nop_slot(si,sj) active(si,sj,st,tag)
block nop_slot(ni:readbuf,nj:u64)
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
  branch ok advance(ni,nj,n1) bad()
block active(ai:readbuf,aj:u64,atail:u64,av:u8)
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
  branch valid advance(ai,aj,atail) bad()
block advance(xi:readbuf,xj:u64,xt:u64)
  five2:u64 = const() {"value":5}
  end:u64 = const() {"value":720}
  next:u64 = int.add.wrap(xj,five2)
  more:bool = compare.lt(next,end)
  branch more slot(xi,next,xt) good()
block good()
  yes:u64 = const() {"value":0}
  ret(yes)
block bad()
  no:u64 = const() {"value":1}
  ret(no)
end
'''
 old=fixed_image().decode();s+=old[old.index('fn copy_range('):old.index('fn patch_header(')]
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
