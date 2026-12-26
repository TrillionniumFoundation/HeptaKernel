#!/usr/bin/env python3
"""Bounded ordinary SPARC64 userspace image with three supplied aligned nonoverlapping neutral code offsets."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1]
OUT=R/"src/hia_neutral_sparc64_dynamic_layout_v1.hepta"
SIZE=512;BASE=0x100000
START=bytes.fromhex("9010200740000000921020098210200191d0206d01000000")
CONSUMER=bytes.fromhex("9de3bf50921000194000000090100018b01a205a81cfe00801000000")
PROVIDER=bytes.fromhex("81c3e0089002000981c3e008901a0009")
def template():
 b=bytearray(SIZE);b[:16]=b"\x7fELF\x02\x02\x01"+bytes(9)
 struct.pack_into(">HHIQQQIHHHHHH",b,16,2,43,1,0,64,0,2,64,56,2,0,0,0)
 struct.pack_into(">IIQQQQQQ",b,64,1,5,0,BASE,BASE,SIZE,SIZE,4096)
 struct.pack_into(">IIQQQQQQ",b,120,0x6474e551,6,0,0,0,0,0,16)
 return b
def valid(s,c,p):
 spans=[(s,s+24),(c,c+28),(p,p+16)]
 return all(lo>=256 and hi<=512 and lo%4==0 for lo,hi in spans) and all(a1<=b0 or b1<=a0 for i,(a0,a1) in enumerate(spans) for b0,b1 in spans[i+1:])
def expected(s,c,p):
 assert valid(s,c,p);b=template();struct.pack_into(">Q",b,24,BASE+s)
 b[s:s+len(START)]=START;b[c:c+len(CONSUMER)]=CONSUMER;b[p:p+len(PROVIDER)]=PROVIDER
 for pos,target in ((s+4,c),(c+8,p)):
  diff=target-pos;assert diff%4==0 and -(1<<29)<=diff//4<(1<<29)
  struct.pack_into(">I",b,pos,0x40000000|((diff//4)&0x3fffffff))
 return b
def author():
 b=template();words=[(i,int.from_bytes(b[i:i+8],"little")) for i in range(0,SIZE,8) if int.from_bytes(b[i:i+8],"little")]
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_sparc64_dynamic_layout_v1)
fn native_hia_neutral_sparc64_dynamic_layout_v1(startpos:u64,cpos:u64,ppos:u64,out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(startpos:u64,cpos:u64,ppos:u64,out:mutbuf)
  msize:usize = const() {"value":512}
  olen:usize = buffer.len(out)
  ook:bool = compare.eq(olen,msize)
  branch ook validate(startpos,cpos,ppos,out) invalid()
block validate(vs:u64,vc:u64,vp:u64,vo:mutbuf)
  vok:bool = call(vs,vc,vp) {"function":"valid_layout"}
  branch vok build(vs,vc,vp,vo) invalid()
block build(bs:u64,bc:u64,bp:u64,bo:mutbuf)
  c:u64 = call(bo) {"function":"clear_all"}
  h0:u64 = call(bo) {"function":"header0"}
  h1:u64 = call(bo) {"function":"header1"}
  entrybase:u64 = const() {"value":1048576}
  entry:u64 = int.add.wrap(entrybase,bs)
  eo:u64 = const() {"value":28}
  ew:u64 = call(bo,eo,entry) {"function":"write4be"}
  sw:u64 = call(bo,bs) {"function":"write_start"}
  cw:u64 = call(bo,bc) {"function":"write_consumer"}
  pw:u64 = call(bo,bp) {"function":"write_provider"}
  rw:u64 = call(bo,bs,bc,bp) {"function":"write_calls"}
  result:u64 = const() {"value":512}
  ret(result)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn valid_layout(s:u64,c:u64,p:u64) -> (bool) effects(trap) entry(start)
block start(s:u64,c:u64,p:u64)
  low:u64 = const() {"value":256}
  sup:u64 = const() {"value":489}
  cup:u64 = const() {"value":485}
  pup:u64 = const() {"value":497}
  mask:u64 = const() {"value":3}
  zero:u64 = const() {"value":0}
  sbelow:bool = compare.lt(s,low)
  cbelow:bool = compare.lt(c,low)
  pbelow:bool = compare.lt(p,low)
  slo:bool = bool.not(sbelow)
  clo:bool = bool.not(cbelow)
  plo:bool = bool.not(pbelow)
  shi:bool = compare.lt(s,sup)
  chi:bool = compare.lt(c,cup)
  phi:bool = compare.lt(p,pup)
  sal0:u64 = bit.and(s,mask)
  cal0:u64 = bit.and(c,mask)
  pal0:u64 = bit.and(p,mask)
  sal:bool = compare.eq(sal0,zero)
  cal:bool = compare.eq(cal0,zero)
  pal:bool = compare.eq(pal0,zero)
  sb0:bool = bool.and(slo,shi)
  sb:bool = bool.and(sb0,sal)
  cb0:bool = bool.and(clo,chi)
  cb:bool = bool.and(cb0,cal)
  pb0:bool = bool.and(plo,phi)
  pb:bool = bool.and(pb0,pal)
  all0:bool = bool.and(sb,cb)
  allb:bool = bool.and(all0,pb)
  branch allb nonoverlap(s,c,p) invalid()
block nonoverlap(ns:u64,nc:u64,np:u64)
  n24:u64 = const() {"value":24}
  n28:u64 = const() {"value":28}
  n16:u64 = const() {"value":16}
  se:u64 = int.add.wrap(ns,n24)
  ce:u64 = int.add.wrap(nc,n28)
  pe:u64 = int.add.wrap(np,n16)
  sc0:bool = compare.le(se,nc)
  sc1:bool = compare.le(ce,ns)
  sc:bool = bool.or(sc0,sc1)
  sp0:bool = compare.le(se,np)
  sp1:bool = compare.le(pe,ns)
  sp:bool = bool.or(sp0,sp1)
  cp0:bool = compare.le(ce,np)
  cp1:bool = compare.le(pe,nc)
  cp:bool = bool.or(cp0,cp1)
  alln0:bool = bool.and(sc,sp)
  alln:bool = bool.and(alln0,cp)
  ret(alln)
block invalid()
  f:bool = const() {"value":false}
  ret(f)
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
fn write_calls(out:mutbuf,startpos:u64,cpos:u64,ppos:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,startpos:u64,cpos:u64,ppos:u64)
  s4:u64 = const() {"value":4}
  s8:u64 = const() {"value":8}
  s2:u64 = const() {"value":2}
  smask:u64 = const() {"value":1073741823}
  sop:u64 = const() {"value":1073741824}
  pcl0:u64 = int.add.wrap(startpos,s4)
  d0:u64 = int.sub.wrap(cpos,pcl0)
  d0q:u64 = int.shr.checked(d0,s2)
  d0f:u64 = bit.and(d0q,smask)
  w0:u64 = bit.or(sop,d0f)
  pcl:u64 = int.add.wrap(cpos,s8)
  d1:u64 = int.sub.wrap(ppos,pcl)
  d1q:u64 = int.shr.checked(d1,s2)
  d1f:u64 = bit.and(d1q,smask)
  w1:u64 = bit.or(sop,d1f)
  wr0:u64 = call(out,pcl0,w0) {"function":"write4be"}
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
 for label,data in (("start",START),("consumer",CONSUMER),("provider",PROVIDER)):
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
