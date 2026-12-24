#!/usr/bin/env python3
"""Bounded neutral SPARC64 unsigned conditional with two fixed-length scalar immediate arms."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/"src/hia_neutral_sparc64_branch_object_v1.hepta"
NAME=b"__ordinary_sparc_branch"
MAX=4;BASE=0x90022000;CMP=0x80a22000;BR=0x1a600000;RET=0x81c3e008;NOP=0x01000000
def layout():
 strings=b"\0"+NAME+b"\0";shstr=b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0"
 symoff=128;stroff=symoff+48;shstroff=stroff+len(strings);end=shstroff+len(shstr);shoff=(end+7)&~7
 return dict(strings=strings,shstr=shstr,symoff=symoff,stroff=stroff,shstroff=shstroff,end=end,shoff=shoff,size=shoff+6*64,
   symbol_size_byte=symoff+24+16+7,section_size_byte=shoff+64+32+7)
def template():
 l=layout();b=bytearray(l["size"]);b[:16]=b"\x7fELF\x02\x02\x01"+bytes(9)
 struct.pack_into(">HHIQQQIHHHHHH",b,16,1,43,1,0,0,l["shoff"],2,64,0,0,64,6,4)
 struct.pack_into(">IBBHQQ",b,l["symoff"]+24,1,0x12,0,1,0,0)
 b[l["stroff"]:l["shstroff"]]=l["strings"];b[l["shstroff"]:l["end"]]=l["shstr"];sh=l["shstr"]
 rows=[(0,)*10,(sh.index(b".text"),1,6,0,64,0,0,0,4,0),(sh.index(b".symtab"),2,0,0,l["symoff"],48,3,1,8,24),
  (sh.index(b".strtab"),3,0,0,l["stroff"],len(l["strings"]),0,0,1,0),(sh.index(b".shstrtab"),3,0,0,l["shstroff"],len(sh),0,0,1,0),
  (sh.index(b".note.GNU-stack"),1,0,0,l["end"],0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into(">IIQQQQIIQQ",b,l["shoff"]+i*64,*row)
 assert b[64:128]==bytes(64) and b[l["symbol_size_byte"]]==b[l["section_size_byte"]]==0
 return b
def expected(threshold,less,ge):
 assert 0<=threshold<4096 and len(less)<=MAX and len(ge)<=MAX
 assert all(0<=op<4 and 0<=imm<8192 for op,imm in less+ge)
 l=layout();b=template()
 words=[CMP|threshold,BR|(4+len(less)),NOP]+[BASE|(op<<19)|raw for op,raw in less]+[RET,NOP]+[BASE|(op<<19)|raw for op,raw in ge]+[RET,NOP]
 for i,w in enumerate(words):struct.pack_into(">I",b,64+i*4,w)
 b[l["symbol_size_byte"]]=b[l["section_size_byte"]]=len(words)*4
 return b
def author():
 l=layout();b=template();words=[(i,int.from_bytes(b[i:i+8],"little")) for i in range(0,len(b),8) if int.from_bytes(b[i:i+8],"little")]
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_sparc64_branch_object_v1)
fn native_hia_neutral_sparc64_branch_object_v1(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  ol:usize = buffer.len(out)
  olen:usize = const() {"value":OUTSIZE}
  outok:bool = compare.eq(ol,olen)
  branch outok validate(input,out) invalid()
block validate(vi:readbuf,vo:mutbuf)
  vn:bool = call(vi) {"function":"validate_input"}
  branch vn write(vi,vo) invalid()
block write(wi:readbuf,wo:mutbuf)
  wc:u64 = call(wo) {"function":"clear_all"}
  wh0:u64 = call(wo) {"function":"header0"}
  wh1:u64 = call(wo) {"function":"header1"}
  wh2:u64 = call(wo) {"function":"header2"}
  wm:u64 = call(wi,wo) {"function":"write_metadata"}
  wp:u64 = call(wi,wo) {"function":"write_prefix"}
  wt:u64 = call(wi,wo) {"function":"write_tails"}
  we:u64 = call(wi,wo) {"function":"emit_records"}
  result:u64 = const() {"value":OUTSIZE}
  ret(result)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn validate_input(input:readbuf) -> (bool) effects(read,trap) entry(start)
block start(input:readbuf)
  il:usize = buffer.len(input)
  four:usize = const() {"value":4}
  short:bool = compare.lt(il,four)
  branch short invalid() count(input,il)
block count(ci:readbuf,cl:usize)
  c1:usize = const() {"value":1}
  c2:usize = const() {"value":2}
  c3:usize = const() {"value":3}
  c16:u8 = const() {"value":16}
  c5:u8 = const() {"value":5}
  hi:u8 = buffer.load(ci,c1)
  nl8:u8 = buffer.load(ci,c2)
  ng8:u8 = buffer.load(ci,c3)
  hf:bool = compare.lt(hi,c16)
  lf:bool = compare.lt(nl8,c5)
  gf:bool = compare.lt(ng8,c5)
  f0:bool = bool.and(hf,lf)
  f1:bool = bool.and(f0,gf)
  nl:u64 = int.cast(nl8) {"mode":"wrap"}
  ng:u64 = int.cast(ng8) {"mode":"wrap"}
  total:u64 = int.add.wrap(nl,ng)
  three:u64 = const() {"value":3}
  four64:u64 = const() {"value":4}
  length0:u64 = int.mul.wrap(total,three)
  length1:u64 = int.add.wrap(length0,four64)
  length:usize = int.cast(length1) {"mode":"wrap"}
  lenok:bool = compare.eq(cl,length)
  good:bool = bool.and(f1,lenok)
  branch good prevalidate(ci,total) invalid()
block prevalidate(pi:readbuf,pn:u64)
  pz:u64 = const() {"value":0}
  pempty:bool = compare.eq(pn,pz)
  branch pempty done() validate(pi,pn,pz)
block validate(vi:readbuf,vn:u64,vj:u64)
  v3:u64 = const() {"value":3}
  v4:u64 = const() {"value":4}
  v6:u64 = const() {"value":6}
  v4b:u8 = const() {"value":4}
  v32:u8 = const() {"value":32}
  vbase:u64 = int.mul.wrap(vj,v3)
  vop0:u64 = int.add.wrap(vbase,v4)
  vhi0:u64 = int.add.wrap(vbase,v6)
  vopidx:usize = int.cast(vop0) {"mode":"wrap"}
  vhiidx:usize = int.cast(vhi0) {"mode":"wrap"}
  vop:u8 = buffer.load(vi,vopidx)
  vhi:u8 = buffer.load(vi,vhiidx)
  vopok:bool = compare.lt(vop,v4b)
  vhiok:bool = compare.lt(vhi,v32)
  vok:bool = bool.and(vopok,vhiok)
  branch vok validated(vi,vn,vj) invalid()
block validated(ai:readbuf,an:u64,aj:u64)
  a1:u64 = const() {"value":1}
  anew:u64 = int.add.wrap(aj,a1)
  amore:bool = compare.lt(anew,an)
  branch amore validate(ai,an,anew) done()
block done()
  dt:bool = const() {"value":true}
  ret(dt)
block invalid()
  bad:bool = const() {"value":false}
  ret(bad)
end
fn clear_all(out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf)
  z:u64 = const() {"value":0}
  jump clear(out,z)
block clear(co:mutbuf,cj:u64)
  c0:u8 = const() {"value":0}
  c1:u64 = const() {"value":1}
  cmax:u64 = const() {"value":OUTSIZE}
  cidx:usize = int.cast(cj) {"mode":"wrap"}
  _ = buffer.store(co,cidx,c0)
  cnext:u64 = int.add.wrap(cj,c1)
  cmore:bool = compare.lt(cnext,cmax)
  branch cmore clear(co,cnext) done()
block done()
  dz:u64 = const() {"value":0}
  ret(dz)
end
fn write_metadata(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  m2:usize = const() {"value":2}
  m3:usize = const() {"value":3}
  ml8:u8 = buffer.load(input,m2)
  mg8:u8 = buffer.load(input,m3)
  ml:u64 = int.cast(ml8) {"mode":"wrap"}
  mg:u64 = int.cast(mg8) {"mode":"wrap"}
  mn:u64 = int.add.wrap(ml,mg)
  m4:u64 = const() {"value":4}
  m28:u64 = const() {"value":28}
  ms0:u64 = int.mul.wrap(mn,m4)
  ms:u64 = int.add.wrap(ms0,m28)
  mb:u8 = int.cast(ms) {"mode":"wrap"}
  msym:usize = const() {"value":SYMSIZEBYTE}
  msec:usize = const() {"value":SECSIZEBYTE}
  _ = buffer.store(out,msym,mb)
  _ = buffer.store(out,msec,mb)
  mz:u64 = const() {"value":0}
  ret(mz)
end
fn write_prefix(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  p0:usize = const() {"value":0}
  p1:usize = const() {"value":1}
  p2:usize = const() {"value":2}
  plow8:u8 = buffer.load(input,p0)
  phi8:u8 = buffer.load(input,p1)
  pn8:u8 = buffer.load(input,p2)
  plow:u64 = int.cast(plow8) {"mode":"wrap"}
  phi:u64 = int.cast(phi8) {"mode":"wrap"}
  pn:u64 = int.cast(pn8) {"mode":"wrap"}
  p8:u64 = const() {"value":8}
  p4:u64 = const() {"value":4}
  phibits:u64 = int.shl.checked(phi,p8)
  pimm:u64 = bit.or(plow,phibits)
  pcmpbase:u64 = const() {"value":CMPWORD}
  pbranchbase:u64 = const() {"value":BRWORD}
  pcmp:u64 = bit.or(pcmpbase,pimm)
  pdisp:u64 = int.add.wrap(pn,p4)
  pbranch:u64 = bit.or(pbranchbase,pdisp)
  pnop:u64 = const() {"value":NOPWORD}
  p64:u64 = const() {"value":64}
  p68:u64 = const() {"value":68}
  p72:u64 = const() {"value":72}
  pw0:u64 = call(out,p64,pcmp) {"function":"write4be"}
  pw1:u64 = call(out,p68,pbranch) {"function":"write4be"}
  pw2:u64 = call(out,p72,pnop) {"function":"write4be"}
  pz:u64 = const() {"value":0}
  ret(pz)
end
fn write_tails(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  t2:usize = const() {"value":2}
  t3:usize = const() {"value":3}
  tl8:u8 = buffer.load(input,t2)
  tg8:u8 = buffer.load(input,t3)
  tl:u64 = int.cast(tl8) {"mode":"wrap"}
  tg:u64 = int.cast(tg8) {"mode":"wrap"}
  tn:u64 = int.add.wrap(tl,tg)
  t4:u64 = const() {"value":4}
  t76:u64 = const() {"value":76}
  t84:u64 = const() {"value":84}
  tl0:u64 = int.mul.wrap(tl,t4)
  tltail:u64 = int.add.wrap(tl0,t76)
  tlnop:u64 = int.add.wrap(tltail,t4)
  tt0:u64 = int.mul.wrap(tn,t4)
  ttail:u64 = int.add.wrap(tt0,t84)
  tnop:u64 = int.add.wrap(ttail,t4)
  tret:u64 = const() {"value":RETWORD}
  tnopword:u64 = const() {"value":NOPWORD}
  tw0:u64 = call(out,tltail,tret) {"function":"write4be"}
  tw1:u64 = call(out,tlnop,tnopword) {"function":"write4be"}
  tw2:u64 = call(out,ttail,tret) {"function":"write4be"}
  tw3:u64 = call(out,tnop,tnopword) {"function":"write4be"}
  tz:u64 = const() {"value":0}
  ret(tz)
end
fn emit_records(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  a2:usize = const() {"value":2}
  a3:usize = const() {"value":3}
  al8:u8 = buffer.load(input,a2)
  ag8:u8 = buffer.load(input,a3)
  al:u64 = int.cast(al8) {"mode":"wrap"}
  ag:u64 = int.cast(ag8) {"mode":"wrap"}
  an:u64 = int.add.wrap(al,ag)
  az:u64 = const() {"value":0}
  empty:bool = compare.eq(an,az)
  branch empty done() emit(input,out,al,an,az)
block emit(ei:readbuf,eo:mutbuf,el:u64,en:u64,ej:u64)
  e1:u64 = const() {"value":1}
  e3:u64 = const() {"value":3}
  e4:u64 = const() {"value":4}
  e5:u64 = const() {"value":5}
  e6:u64 = const() {"value":6}
  e8:u64 = const() {"value":8}
  e19:u64 = const() {"value":19}
  e76:u64 = const() {"value":76}
  e84:u64 = const() {"value":84}
  ebase:u64 = const() {"value":BASEWORD}
  eoff:u64 = int.mul.wrap(ej,e3)
  eopoff:u64 = int.add.wrap(eoff,e4)
  elowoff:u64 = int.add.wrap(eoff,e5)
  ehioff:u64 = int.add.wrap(eoff,e6)
  eopidx:usize = int.cast(eopoff) {"mode":"wrap"}
  elowidx:usize = int.cast(elowoff) {"mode":"wrap"}
  ehiidx:usize = int.cast(ehioff) {"mode":"wrap"}
  eop8:u8 = buffer.load(ei,eopidx)
  elo8:u8 = buffer.load(ei,elowidx)
  ehi8:u8 = buffer.load(ei,ehiidx)
  eop:u64 = int.cast(eop8) {"mode":"wrap"}
  elo:u64 = int.cast(elo8) {"mode":"wrap"}
  ehi:u64 = int.cast(ehi8) {"mode":"wrap"}
  eopbits:u64 = int.shl.checked(eop,e19)
  ehibits:u64 = int.shl.checked(ehi,e8)
  eimm:u64 = bit.or(elo,ehibits)
  eword0:u64 = bit.or(ebase,eopbits)
  eword:u64 = bit.or(eword0,eimm)
  eless:bool = compare.lt(ej,el)
  eposbase:u64 = select(eless,e76,e84)
  epos0:u64 = int.mul.wrap(ej,e4)
  epos:u64 = int.add.wrap(epos0,eposbase)
  ew:u64 = call(eo,epos,eword) {"function":"write4be"}
  enext:u64 = int.add.wrap(ej,e1)
  emore:bool = compare.lt(enext,en)
  branch emore emit(ei,eo,el,en,enext) done()
block done()
  dz:u64 = const() {"value":0}
  ret(dz)
end
'''
 for key,val in {"OUTSIZE":l["size"],"SYMSIZEBYTE":l["symbol_size_byte"],"SECSIZEBYTE":l["section_size_byte"],"BASEWORD":BASE,"CMPWORD":CMP,"BRWORD":BR,"RETWORD":RET,"NOPWORD":NOP}.items():s=s.replace(key,str(val))
 for k,items in enumerate((words[:len(words)//3],words[len(words)//3:2*len(words)//3],words[2*len(words)//3:])):
  s+=f'fn header{k}(out:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(out:mutbuf)\n'
  for i,(offset,value) in enumerate(items):s+=f'  offset{i}:u64 = const() {{"value":{offset}}}\n  word{i}:u64 = const() {{"value":{value}}}\n  status{i}:u64 = call(out,offset{i},word{i}) {{"function":"write8"}}\n'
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
 print(layout()["size"],hashlib.sha256(raw).hexdigest())
