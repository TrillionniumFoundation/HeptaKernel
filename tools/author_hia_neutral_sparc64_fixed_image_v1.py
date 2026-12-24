#!/usr/bin/env python3
"""One fixed ordinary SPARC64 userspace image, two predetermined neutral layouts."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1]
OUT=R/"src/hia_neutral_sparc64_fixed_image_v1.hepta"
SIZE=512;BASE=0x100000;ENTRY=BASE+256
START=bytes.fromhex("9010200740000000921020098210200191d0206d01000000")
CONSUMER=bytes.fromhex("9de3bf50921000194000000090100018b01a205a81cfe00801000000")
PROVIDER=bytes.fromhex("81c3e0089002000981c3e008901a0009")
def template():
 b=bytearray(SIZE);b[:16]=b"\x7fELF\x02\x02\x01"+bytes(9)
 struct.pack_into(">HHIQQQIHHHHHH",b,16,2,43,1,ENTRY,64,0,2,64,56,2,0,0,0)
 struct.pack_into(">IIQQQQQQ",b,64,1,5,0,BASE,BASE,SIZE,SIZE,4096)
 struct.pack_into(">IIQQQQQQ",b,120,0x6474e551,6,0,0,0,0,0,16)
 b[256:280]=START
 return b
def expected(mode):
 assert mode in (0,1);b=template();c,p=(288,320) if mode==0 else (320,288)
 b[c:c+len(CONSUMER)]=CONSUMER;b[p:p+len(PROVIDER)]=PROVIDER
 for pos,target in ((260,c),(c+8,p)):
  diff=target-pos;assert diff%4==0 and -(1<<29)<=diff//4<(1<<29)
  struct.pack_into(">I",b,pos,0x40000000|((diff//4)&0x3fffffff))
 return b
def author():
 b=template();words=[(i,int.from_bytes(b[i:i+8],"little")) for i in range(0,SIZE,8) if int.from_bytes(b[i:i+8],"little")]
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_sparc64_fixed_image_v1)
fn native_hia_neutral_sparc64_fixed_image_v1(mode:u64,out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(mode:u64,out:mutbuf)
  m2:u64 = const() {"value":2}
  msize:usize = const() {"value":512}
  mok:bool = compare.lt(mode,m2)
  olen:usize = buffer.len(out)
  ook:bool = compare.eq(olen,msize)
  ok:bool = bool.and(mok,ook)
  branch ok build(mode,out) invalid()
block build(bm:u64,bo:mutbuf)
  bz:u64 = const() {"value":0}
  b288:u64 = const() {"value":288}
  b320:u64 = const() {"value":320}
  first:bool = compare.eq(bm,bz)
  cpos:u64 = select(first,b288,b320)
  ppos:u64 = select(first,b320,b288)
  c:u64 = call(bo) {"function":"clear_all"}
  h0:u64 = call(bo) {"function":"header0"}
  h1:u64 = call(bo) {"function":"header1"}
  cw:u64 = call(bo,cpos) {"function":"write_consumer"}
  pw:u64 = call(bo,ppos) {"function":"write_provider"}
  rw:u64 = call(bo,cpos,ppos) {"function":"write_calls"}
  result:u64 = const() {"value":512}
  ret(result)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn clear_all(out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf)
  z:u64 = const() {"value":0}
  jump clear(out,z)
block clear(co:mutbuf,cj:u64)
  c0:u8 = const() {"value":0}
  c1:u64 = const() {"value":1}
  cmax:u64 = const() {"value":512}
  cidx:usize = int.cast(cj) {"mode":"wrap"}
  _ = buffer.store(co,cidx,c0)
  cnext:u64 = int.add.wrap(cj,c1)
  cmore:bool = compare.lt(cnext,cmax)
  branch cmore clear(co,cnext) done()
block done()
  dz:u64 = const() {"value":0}
  ret(dz)
end
fn write_calls(out:mutbuf,cpos:u64,ppos:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,cpos:u64,ppos:u64)
  s260:u64 = const() {"value":260}
  s8:u64 = const() {"value":8}
  s2:u64 = const() {"value":2}
  smask:u64 = const() {"value":1073741823}
  sop:u64 = const() {"value":1073741824}
  d0:u64 = int.sub.wrap(cpos,s260)
  d0q:u64 = int.shr.checked(d0,s2)
  d0f:u64 = bit.and(d0q,smask)
  w0:u64 = bit.or(sop,d0f)
  pcl:u64 = int.add.wrap(cpos,s8)
  d1:u64 = int.sub.wrap(ppos,pcl)
  d1q:u64 = int.shr.checked(d1,s2)
  d1f:u64 = bit.and(d1q,smask)
  w1:u64 = bit.or(sop,d1f)
  wr0:u64 = call(out,s260,w0) {"function":"write4be"}
  wr1:u64 = call(out,pcl,w1) {"function":"write4be"}
  z:u64 = const() {"value":0}
  ret(z)
end
'''
 for k,items in enumerate((words[:len(words)//2],words[len(words)//2:])):
  s+=f'fn header{k}(out:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(out:mutbuf)\n'
  for i,(offset,val) in enumerate(items):
   s+=f'  offset{i}:u64 = const() {{"value":{offset}}}\n  word{i}:u64 = const() {{"value":{val}}}\n  item{i}:u64 = call(out,offset{i},word{i}) {{"function":"write8"}}\n'
  s+='  z:u64 = const() {"value":0}\n  ret(z)\nend\n'
 for label,data in (("consumer",CONSUMER),("provider",PROVIDER)):
  s+=f'fn write_{label}(out:mutbuf,base:u64) -> (u64) effects(write,trap) entry(start)\nblock start(out:mutbuf,base:u64)\n'
  for i in range(0,len(data),4):
   val=int.from_bytes(data[i:i+4],"big");s+=f'  off{i}:u64 = const() {{"value":{i}}}\n  pos{i}:u64 = int.add.wrap(base,off{i})\n  word{i}:u64 = const() {{"value":{val}}}\n  item{i}:u64 = call(out,pos{i},word{i}) {{"function":"write4be"}}\n'
  s+='  z:u64 = const() {"value":0}\n  ret(z)\nend\n'
 s+='''fn write8(out:mutbuf,at:u64,word:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,at:u64,word:u64)
  z0:u64 = const() {"value":0}
  jump loop(out,at,word,z0)
block loop(lo:mutbuf,la:u64,lw:u64,li:u64)
  l1:u64 = const() {"value":1}
  l8:u64 = const() {"value":8}
  lshift:u64 = int.mul.wrap(li,l8)
  lval:u64 = int.shr.checked(lw,lshift)
  lb:u8 = int.cast(lval) {"mode":"wrap"}
  lpos:u64 = int.add.wrap(la,li)
  lidx:usize = int.cast(lpos) {"mode":"wrap"}
  _ = buffer.store(lo,lidx,lb)
  lnext:u64 = int.add.wrap(li,l1)
  lmore:bool = compare.lt(lnext,l8)
  branch lmore loop(lo,la,lw,lnext) done()
block done()
  zz:u64 = const() {"value":0}
  ret(zz)
end
fn write4be(out:mutbuf,at:u64,word:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,at:u64,word:u64)
  z0:u64 = const() {"value":0}
  jump loop(out,at,word,z0)
block loop(lo:mutbuf,la:u64,lw:u64,li:u64)
  l1:u64 = const() {"value":1}
  l3:u64 = const() {"value":3}
  l4:u64 = const() {"value":4}
  l8:u64 = const() {"value":8}
  lrev:u64 = int.sub.wrap(l3,li)
  lshift:u64 = int.mul.wrap(lrev,l8)
  lval:u64 = int.shr.checked(lw,lshift)
  lb:u8 = int.cast(lval) {"mode":"wrap"}
  lpos:u64 = int.add.wrap(la,li)
  lidx:usize = int.cast(lpos) {"mode":"wrap"}
  _ = buffer.store(lo,lidx,lb)
  lnext:u64 = int.add.wrap(li,l1)
  lmore:bool = compare.lt(lnext,l4)
  branch lmore loop(lo,la,lw,lnext) done()
block done()
  zz:u64 = const() {"value":0}
  ret(zz)
end
'''
 return s.encode()
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
