#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact host-pinned eight-neutral-object shape and operation verifier / image-input packer."""
import argparse,hashlib
from pathlib import Path
from author_hia_neutral_i386_image_v1 import author as fixed_image
from author_hia_neutral_i386_binary_object_v1 import OPS
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_joint_pack_v1.hepta'
RANGES=[(96,101),(532,540),(968,1048),(1477,1481),(1487,1527),(1528,1568),(2011,2051),(2500,2504),(3580,3836)]
def author():
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_i386_joint_pack_v1)
fn native_hia_neutral_i386_joint_pack_v1(input:readbuf,reference:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,reference:readbuf,out:mutbuf)
  need:usize = const() {"value":4180}
  packed:usize = const() {"value":614}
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
  branch match ops(vi,vo) bad()
block ops(ci:readbuf,co:mutbuf)
  check:u64 = call(ci) {"function":"validate_ops"}
  cz:u64 = const() {"value":0}
  valid:bool = compare.eq(check,cz)
  branch valid pack(ci,co) bad()
block pack(pi:readbuf,po:mutbuf)
'''
 def pack(src,dst,n):return src+(dst<<16)+(n<<32)
 for i,(src,dst,n) in enumerate([(0,0,28),(92,28,10),(524,38,20),(964,58,85),(1472,143,97),(1992,240,71),(2484,311,21),(3036,332,26),(3580,358,256)]):
  s+=f'  plan{i}:u64 = const() {{"value":{pack(src,dst,n)}}}\n  cp{i}:u64 = call(pi,po,plan{i}) {{"function":"copy_range"}}\n'
 s+='''  result:u64 = const() {"value":614}
  ret(result)
block bad()
  err:u64 = const() {"value":9223372036854775808}
  ret(err)
end
fn validate_fixed(input:readbuf,reference:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,reference:readbuf)
  startat:u64 = const() {"value":28}
  jump loop(input,reference,startat)
block loop(li:readbuf,lr:readbuf,lj:u64)
  flag:u64 = call(lj) {"function":"skip_at"}
  zero:u64 = const() {"value":0}
  must_compare:bool = compare.eq(flag,zero)
  branch must_compare compare(li,lr,lj) advance(li,lr,lj)
block compare(ci:readbuf,cr:readbuf,cj:u64)
  idx:usize = int.cast(cj) {"mode":"wrap"}
  a:u8 = buffer.load(ci,idx)
  b:u8 = buffer.load(cr,idx)
  eq:bool = compare.eq(a,b)
  branch eq advance(ci,cr,cj) bad()
block advance(ai:readbuf,ar:readbuf,aj:u64)
  one:u64 = const() {"value":1}
  end:u64 = const() {"value":4180}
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
fn skip_at(at:u64) -> (u64) effects(trap) entry(start)
block start(at:u64)
'''
 for i,(lo,hi) in enumerate(RANGES):
  s+=f'  lo{i}:u64 = const() {{"value":{lo}}}\n  hi{i}:u64 = const() {{"value":{hi}}}\n  a{i}:bool = compare.ge(at,lo{i})\n  b{i}:bool = compare.lt(at,hi{i})\n  c{i}:bool = bool.and(a{i},b{i})\n'
  if i:s+=f'  x{i}:bool = bool.or(c{i},'+('c0' if i==1 else f'x{i-1}')+')\n'
 s+=f'''  branch x{len(RANGES)-1} yes() no()
block yes()
  one:u64 = const() {{"value":1}}
  ret(one)
block no()
  z:u64 = const() {{"value":0}}
  ret(z)
end
fn validate_ops(input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf)
  at:usize = const() {{"value":96}}
  tag:u8 = buffer.load(input,at)
  add:u8 = const() {{"value":5}}
  xor:u8 = const() {{"value":53}}
  a:bool = compare.eq(tag,add)
  b:bool = compare.eq(tag,xor)
  ok:bool = bool.or(a,b)
  branch ok binary(input) bad()
block binary(bi:readbuf)
  at2:u64 = const() {{"value":532}}
  word:u64 = call(bi,at2) {{"function":"read8"}}
  val:u64 = call(word) {{"function":"check_binary"}}
  z:u64 = const() {{"value":0}}
  good:bool = compare.eq(val,z)
  branch good chains(bi) bad()
block chains(ci:readbuf)
'''
 for i,(a,b) in enumerate([(968,1048),(1487,1527),(1528,1568),(2011,2051)]):
  s+=f'  lo{i}:u64 = const() {{"value":{a}}}\n  hi{i}:u64 = const() {{"value":{b}}}\n  c{i}:u64 = call(ci,lo{i},hi{i}) {{"function":"validate_chain"}}\n'
 s+='''  x:u64 = bit.or(c0,c1)
  y:u64 = bit.or(c2,c3)
  all:u64 = bit.or(x,y)
  ret(all)
block bad()
  err:u64 = const() {"value":1}
  ret(err)
end
fn check_binary(word:u64) -> (u64) effects(trap) entry(start)
block start(word:u64)
  jump choose0(word)
'''
 for i,op in enumerate(OPS):
  val=int.from_bytes(op+b'\x90'*(8-len(op)),'little')
  s+=f'block choose{i}(v{i}:u64)\n  w{i}:u64 = const() {{"value":{val}}}\n  eq{i}:bool = compare.eq(v{i},w{i})\n  branch eq{i} good() '+(f'choose{i+1}(v{i})' if i<len(OPS)-1 else 'bad()')+'\n'
 s+='''block good()
  z:u64 = const() {"value":0}
  ret(z)
block bad()
  e:u64 = const() {"value":1}
  ret(e)
end
fn read8(input:readbuf,at:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,at:u64)
  z:u64 = const() {"value":0}
  jump loop(input,at,z,z)
block loop(li:readbuf,la:u64,lj:u64,lv:u64)
  one:u64 = const() {"value":1}
  eight:u64 = const() {"value":8}
  pos:u64 = int.add.wrap(la,lj)
  idx:usize = int.cast(pos) {"mode":"wrap"}
  b:u8 = buffer.load(li,idx)
  wide:u64 = int.cast(b) {"mode":"wrap"}
  sh:u64 = int.mul.wrap(lj,eight)
  w:u64 = int.shl.checked(wide,sh)
  val:u64 = bit.or(lv,w)
  nxt:u64 = int.add.wrap(lj,one)
  more:bool = compare.lt(nxt,eight)
  branch more loop(li,la,nxt,val) done(val)
block done(v:u64)
  ret(v)
end
fn validate_chain(input:readbuf,startat:u64,stop:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,startat:u64,stop:u64)
  z:u64 = const() {"value":0}
  jump loop(input,startat,stop,z)
block loop(li:readbuf,lp:u64,le:u64,lt:u64)
  kind:u64 = call(li,lp) {"function":"check_slot"}
  two:u64 = const() {"value":2}
  one:u64 = const() {"value":1}
  badkind:bool = compare.eq(kind,two)
  isnop:bool = compare.eq(kind,one)
  branch badkind bad() notbad(li,lp,le,lt,isnop)
block notbad(ni:readbuf,np:u64,ne:u64,nt:u64,nn:bool)
  n1:u64 = const() {"value":1}
  branch nn advance(ni,np,ne,n1) active(ni,np,ne,nt)
block active(ai:readbuf,ap:u64,ae:u64,at:u64)
  z0:u64 = const() {"value":0}
  good:bool = compare.eq(at,z0)
  branch good advance(ai,ap,ae,at) bad()
block advance(xi:readbuf,xp:u64,xe:u64,xt:u64)
  five:u64 = const() {"value":5}
  next:u64 = int.add.wrap(xp,five)
  more:bool = compare.lt(next,xe)
  branch more loop(xi,next,xe,xt) good()
block good()
  yes:u64 = const() {"value":0}
  ret(yes)
block bad()
  no:u64 = const() {"value":1}
  ret(no)
end
fn check_slot(input:readbuf,at:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,at:u64)
  idx:usize = int.cast(at) {"mode":"wrap"}
  tag:u8 = buffer.load(input,idx)
  nop:u8 = const() {"value":144}
  isnop:bool = compare.eq(tag,nop)
  branch isnop nopcheck(input,at) active(tag)
block nopcheck(ni:readbuf,nj:u64)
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
  nb1:u8 = buffer.load(ni,a1)
  nb2:u8 = buffer.load(ni,a2)
  nb3:u8 = buffer.load(ni,a3)
  nb4:u8 = buffer.load(ni,a4)
  eq1:bool = compare.eq(nb1,n144)
  eq2:bool = compare.eq(nb2,n144)
  eq3:bool = compare.eq(nb3,n144)
  eq4:bool = compare.eq(nb4,n144)
  first:bool = bool.and(eq1,eq2)
  second:bool = bool.and(eq3,eq4)
  ok:bool = bool.and(first,second)
  branch ok nopgood() bad()
block active(av:u8)
  five:u8 = const() {"value":5}
  fiftythree:u8 = const() {"value":53}
  thirtyseven:u8 = const() {"value":37}
  thirteen:u8 = const() {"value":13}
  fortyfive:u8 = const() {"value":45}
  a:bool = compare.eq(av,five)
  b:bool = compare.eq(av,fiftythree)
  c:bool = compare.eq(av,thirtyseven)
  d:bool = compare.eq(av,thirteen)
  e:bool = compare.eq(av,fortyfive)
  ab:bool = bool.or(a,b)
  cd:bool = bool.or(c,d)
  abcd:bool = bool.or(ab,cd)
  allowed:bool = bool.or(abcd,e)
  branch allowed activegood() bad()
block activegood()
  z:u64 = const() {"value":0}
  ret(z)
block nopgood()
  o:u64 = const() {"value":1}
  ret(o)
block bad()
  err:u64 = const() {"value":2}
  ret(err)
end
'''
 old=fixed_image().decode();s+=old[old.index('fn copy_range('):old.index('fn patch_header(')]
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
