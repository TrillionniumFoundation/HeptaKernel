#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed, anonymous, user-mode-only i386 image writer for eight already validated neutral text/data slices."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_joint_image_v1.hepta'
START=bytes.fromhex('83ec0c6a07e8fcffffff83c4103d101010100f85c100000083ec086a036a07e8fcffffff83c4103d202020200f85a700000083ec0c6a07e8fcffffff83c4103d303030300f858f00000083ec0c6a07e8fcffffff83c4103d40404040757b83ec086a036a07e8fcffffff83c4103d50505050756585d2756183ec0c6a07e8fcffffff83c4103d60606060754d83ec0c68ff000000e8fcffffff83c4103d70707070753683ec086a116a07e8fcffffff83c4103d00000000752083fa01751b83ec0c6800010000e8fcffffff83c4103d00010000750431dbeb05bb02000000b801000000cd80')
def structure():
 b=bytearray(4352);b[:16]=b'\x7fELF\x01\x01\x01'+bytes(9)
 struct.pack_into('<HHIIIIIHHHHHH',b,16,2,3,1,0,52,0,0,52,32,2,0,0,0)
 struct.pack_into('<IIIIIIII',b,52,1,0,0,0,1024,1024,5,4096)
 struct.pack_into('<IIIIIIII',b,84,1,4096,0,0,256,256,4,4096)
 b[128:357]=START
 return b
def author():
 b=structure();words=[(i,int.from_bytes(b[i:i+8],'little')) for i in range(0,len(b),8) if int.from_bytes(b[i:i+8],'little')];groups=[words[i:i+9] for i in range(0,len(words),9)]
 def pack(src,dst,n):return src+(dst<<16)+(n<<32)
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_i386_joint_image_v1)
fn native_hia_neutral_i386_joint_image_v1(base:u64,input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(base:u64,input:readbuf,out:mutbuf)
  b1:u64 = const() {"value":134512640}
  b2:u64 = const() {"value":268435456}
  a:bool = compare.eq(base,b1)
  b:bool = compare.eq(base,b2)
  bb:bool = bool.or(a,b)
  inlen:usize = buffer.len(input)
  outlen:usize = buffer.len(out)
  needin:usize = const() {"value":614}
  needout:usize = const() {"value":4352}
  inok:bool = compare.eq(inlen,needin)
  outok:bool = compare.eq(outlen,needout)
  lens:bool = bool.and(inok,outok)
  ok:bool = bool.and(bb,lens)
  branch ok build(base,input,out) bad()
block build(bbase:u64,bi:readbuf,bo:mutbuf)
  cleared:u64 = call(bo) {"function":"clear"}
'''
 for k in range(len(groups)):s+=f'  h{k}:u64 = call(bo) {{"function":"header{k}"}}\n'
 for j,(src,dst,n) in enumerate([(28,512,10),(38,544,20),(58,576,85),(143,672,97),(240,784,71),(311,864,21),(332,896,26),(358,4096,256),(0,142,4),(4,168,4),(8,192,4),(12,216,4),(16,238,4),(20,262,4),(24,285,4)]):
  s+=f'  plan{j}:u64 = const() {{"value":{pack(src,dst,n)}}}\n  cp{j}:u64 = call(bi,bo,plan{j}) {{"function":"copy_range"}}\n'
 s+='''  hd:u64 = call(bo,bbase) {"function":"patch_header"}
  rel0:u64 = call(bo,bbase) {"function":"patch_relocs0"}
  rel1:u64 = call(bo,bbase) {"function":"patch_relocs1"}
  rel2:u64 = call(bo,bbase) {"function":"patch_relocs2"}
  retv:u64 = const() {"value":4352}
  ret(retv)
block bad()
  err:u64 = const() {"value":9223372036854775808}
  ret(err)
end
fn clear(out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf)
  z:u64 = const() {"value":0}
  jump loop(out,z)
block loop(lo:mutbuf,li:u64)
  l0:u8 = const() {"value":0}
  l1:u64 = const() {"value":1}
  end:u64 = const() {"value":4352}
  idx:usize = int.cast(li) {"mode":"wrap"}
  _ = buffer.store(lo,idx,l0)
  next:u64 = int.add.wrap(li,l1)
  more:bool = compare.lt(next,end)
  branch more loop(lo,next) done()
block done()
  zval:u64 = const() {"value":0}
  ret(zval)
end
fn copy_range(input:readbuf,out:mutbuf,plan:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf,plan:u64)
  mask:u64 = const() {"value":65535}
  sixteen:u64 = const() {"value":16}
  thirtytwo:u64 = const() {"value":32}
  src:u64 = bit.and(plan,mask)
  p2:u64 = int.shr.checked(plan,sixteen)
  dst:u64 = bit.and(p2,mask)
  count:u64 = int.shr.checked(plan,thirtytwo)
  z:u64 = const() {"value":0}
  jump loop(input,out,src,dst,count,z)
block loop(li:readbuf,lo:mutbuf,ls:u64,ld:u64,ln:u64,lj:u64)
  l1:u64 = const() {"value":1}
  sp:u64 = int.add.wrap(ls,lj)
  dp:u64 = int.add.wrap(ld,lj)
  si:usize = int.cast(sp) {"mode":"wrap"}
  di:usize = int.cast(dp) {"mode":"wrap"}
  byte:u8 = buffer.load(li,si)
  _ = buffer.store(lo,di,byte)
  next:u64 = int.add.wrap(lj,l1)
  more:bool = compare.lt(next,ln)
  branch more loop(li,lo,ls,ld,ln,next) done()
block done()
  zval:u64 = const() {"value":0}
  ret(zval)
end
fn patch_header(out:mutbuf,base:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,base:u64)
  p128:u64 = const() {"value":128}
  p4096:u64 = const() {"value":4096}
  entry:u64 = int.add.wrap(base,p128)
  data:u64 = int.add.wrap(base,p4096)
'''
 for j,(pos,value) in enumerate([(24,'entry'),(60,'base'),(64,'base'),(92,'data'),(96,'data')]):
  s+=f'  at{j}:u64 = const() {{"value":{pos}}}\n  r{j}:u64 = call(out,at{j},{value}) {{"function":"write4"}}\n'
 s+='''  done:u64 = const() {"value":0}
  ret(done)
end
'''
 for g,pairs in enumerate([[(134,512),(160,544),(184,576),(208,672)],[(230,784),(254,864),(277,896),(299,784)],[(327,896),(872,576)]]):
  s+=f'''fn patch_relocs{g}(out:mutbuf,base:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,base:u64)
  four:u64 = const() {{"value":4}}
'''
  for j,(at,target) in enumerate(pairs):
   s+=f'  place{j}:u64 = const() {{"value":{at}}}\n  target{j}:u64 = const() {{"value":{target}}}\n  p{j}:u64 = int.add.wrap(base,place{j})\n  s{j}:u64 = int.add.wrap(base,target{j})\n  delta{j}:u64 = int.sub.wrap(s{j},p{j})\n  val{j}:u64 = int.sub.wrap(delta{j},four)\n  r{j}:u64 = call(out,place{j},val{j}) {{"function":"write4"}}\n'
  if g==2:s+='''  datapos:u64 = const() {"value":911}
  datav:u64 = const() {"value":4096}
  dataval:u64 = int.add.wrap(base,datav)
  rd:u64 = call(out,datapos,dataval) {"function":"write4"}
'''
  s+='  done:u64 = const() {"value":0}\n  ret(done)\nend\n'
 for k,items in enumerate(groups):
  s+=f'fn header{k}(out:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(out:mutbuf)\n'
  for j,(off,val) in enumerate(items):s+=f'  at{j}:u64 = const() {{"value":{off}}}\n  v{j}:u64 = const() {{"value":{val}}}\n  r{j}:u64 = call(out,at{j},v{j}) {{"function":"write8"}}\n'
  s+='  z:u64 = const() {"value":0}\n  ret(z)\nend\n'
 for n in (4,8):
  s+=f'''fn write{n}(out:mutbuf,at:u64,word:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,at:u64,word:u64)
  z:u64 = const() {{"value":0}}
  jump loop(out,at,word,z)
block loop(lo:mutbuf,la:u64,lw:u64,li:u64)
  one:u64 = const() {{"value":1}}
  eight:u64 = const() {{"value":8}}
  count:u64 = const() {{"value":{n}}}
  shift:u64 = int.mul.wrap(li,eight)
  raw:u64 = int.shr.checked(lw,shift)
  byte:u8 = int.cast(raw) {{"mode":"wrap"}}
  pos:u64 = int.add.wrap(la,li)
  idx:usize = int.cast(pos) {{"mode":"wrap"}}
  _ = buffer.store(lo,idx,byte)
  next:u64 = int.add.wrap(li,one)
  more:bool = compare.lt(next,count)
  branch more loop(lo,la,lw,next) done()
block done()
  zz:u64 = const() {{"value":0}}
  ret(zz)
end
'''
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
