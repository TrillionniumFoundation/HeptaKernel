#!/usr/bin/env python3
"""Bounded neutral SPARC64 scalar immediate chain object, not general code generation."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/"src/hia_neutral_sparc64_chain_object_v1.hepta"
NAME=b"__ordinary_sparc_chain"
MAX=8;BASE=0x90022000;RET=0x81c3e008;NOP=0x01000000
def layout():
 strings=b"\0"+NAME+b"\0";shstr=b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0"
 symoff=104;stroff=symoff+48;shstroff=stroff+len(strings);end=shstroff+len(shstr);shoff=(end+7)&~7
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
 assert b[64:104]==bytes(40) and b[l["symbol_size_byte"]]==b[l["section_size_byte"]]==0
 return b
def expected(records):
 assert len(records)<=MAX and all(0<=op<4 and 0<=imm<8192 for op,imm in records)
 l=layout();b=template();words=[BASE|(op<<19)|raw for op,raw in records]+[RET,NOP]
 for i,w in enumerate(words):struct.pack_into(">I",b,64+i*4,w)
 b[l["symbol_size_byte"]]=b[l["section_size_byte"]]=len(words)*4
 return b
def author():
 l=layout();b=template();words=[(i,int.from_bytes(b[i:i+8],"little")) for i in range(0,len(b),8) if int.from_bytes(b[i:i+8],"little")]
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_sparc64_chain_object_v1)
fn native_hia_neutral_sparc64_chain_object_v1(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  ol:usize = buffer.len(out)
  olen:usize = const() {"value":OUTSIZE}
  outok:bool = compare.eq(ol,olen)
  branch outok validate(input,out) invalid()
block validate(vi:readbuf,vo:mutbuf)
  vn:u64 = call(vi) {"function":"validate_input"}
  v9:u64 = const() {"value":9}
  vg:bool = compare.lt(vn,v9)
  branch vg write(vi,vo,vn) invalid()
block write(wi:readbuf,wo:mutbuf,wn:u64)
  wc:u64 = call(wo) {"function":"clear_all"}
  wh0:u64 = call(wo) {"function":"header0"}
  wh1:u64 = call(wo) {"function":"header1"}
  wh2:u64 = call(wo) {"function":"header2"}
  we:u64 = call(wi,wo,wn) {"function":"emit_chain"}
  result:u64 = const() {"value":OUTSIZE}
  ret(result)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn validate_input(input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf)
  il:usize = buffer.len(input)
  one:usize = const() {"value":1}
  empty:bool = compare.lt(il,one)
  branch empty invalid() count(input,il)
block count(ci:readbuf,cl:usize)
  z:usize = const() {"value":0}
  count8:u8 = buffer.load(ci,z)
  n:u64 = int.cast(count8) {"mode":"wrap"}
  nine:u64 = const() {"value":9}
  three:u64 = const() {"value":3}
  one64:u64 = const() {"value":1}
  length0:u64 = int.mul.wrap(n,three)
  length1:u64 = int.add.wrap(length0,one64)
  length:usize = int.cast(length1) {"mode":"wrap"}
  nf:bool = compare.lt(n,nine)
  lf:bool = compare.eq(cl,length)
  good:bool = bool.and(nf,lf)
  branch good prevalidate(ci,n) invalid()
block prevalidate(pi:readbuf,pn:u64)
  pz:u64 = const() {"value":0}
  pempty:bool = compare.eq(pn,pz)
  branch pempty done(pn) validate(pi,pn,pz)
block validate(vi:readbuf,vn:u64,vj:u64)
  v3:u64 = const() {"value":3}
  v1:u64 = const() {"value":1}
  v4:u8 = const() {"value":4}
  v32:u8 = const() {"value":32}
  vbase:u64 = int.mul.wrap(vj,v3)
  vop0:u64 = int.add.wrap(vbase,v1)
  vhi0:u64 = int.add.wrap(vbase,v3)
  vopidx:usize = int.cast(vop0) {"mode":"wrap"}
  vhiidx:usize = int.cast(vhi0) {"mode":"wrap"}
  vop:u8 = buffer.load(vi,vopidx)
  vhi:u8 = buffer.load(vi,vhiidx)
  vopok:bool = compare.lt(vop,v4)
  vhiok:bool = compare.lt(vhi,v32)
  vok:bool = bool.and(vopok,vhiok)
  branch vok validated(vi,vn,vj) invalid()
block validated(ai:readbuf,an:u64,aj:u64)
  a1:u64 = const() {"value":1}
  anew:u64 = int.add.wrap(aj,a1)
  amore:bool = compare.lt(anew,an)
  branch amore validate(ai,an,anew) done(an)
block done(dn:u64)
  ret(dn)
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
fn emit_chain(input:readbuf,out:mutbuf,n:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf,n:u64)
  h4:u64 = const() {"value":4}
  h8:u64 = const() {"value":8}
  hcount:u64 = int.mul.wrap(n,h4)
  hsize:u64 = int.add.wrap(hcount,h8)
  hbyte:u8 = int.cast(hsize) {"mode":"wrap"}
  hsym:usize = const() {"value":SYMSIZEBYTE}
  hsec:usize = const() {"value":SECSIZEBYTE}
  _ = buffer.store(out,hsym,hbyte)
  _ = buffer.store(out,hsec,hbyte)
  hz:u64 = const() {"value":0}
  hempty:bool = compare.eq(n,hz)
  branch hempty finish(out,n) emit(input,out,n,hz)
block emit(ei:readbuf,eo:mutbuf,en:u64,ej:u64)
  e1:u64 = const() {"value":1}
  e2:u64 = const() {"value":2}
  e3:u64 = const() {"value":3}
  e4:u64 = const() {"value":4}
  e8:u64 = const() {"value":8}
  e19:u64 = const() {"value":19}
  e64:u64 = const() {"value":64}
  ebase:u64 = const() {"value":BASEWORD}
  eoff:u64 = int.mul.wrap(ej,e3)
  eopoff:u64 = int.add.wrap(eoff,e1)
  elowoff:u64 = int.add.wrap(eoff,e2)
  ehioff:u64 = int.add.wrap(eoff,e3)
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
  epos0:u64 = int.mul.wrap(ej,e4)
  epos:u64 = int.add.wrap(epos0,e64)
  ew:u64 = call(eo,epos,eword) {"function":"write4be"}
  enext:u64 = int.add.wrap(ej,e1)
  emore:bool = compare.lt(enext,en)
  branch emore emit(ei,eo,en,enext) finish(eo,en)
block finish(fo:mutbuf,fn:u64)
  f4:u64 = const() {"value":4}
  f64:u64 = const() {"value":64}
  fret:u64 = const() {"value":RETWORD}
  fnop:u64 = const() {"value":NOPWORD}
  fpos0:u64 = int.mul.wrap(fn,f4)
  fpos:u64 = int.add.wrap(fpos0,f64)
  fnpos:u64 = int.add.wrap(fpos,f4)
  fw0:u64 = call(fo,fpos,fret) {"function":"write4be"}
  fw1:u64 = call(fo,fnpos,fnop) {"function":"write4be"}
  fresult:u64 = const() {"value":0}
  ret(fresult)
end
'''
 for key,val in {"OUTSIZE":l["size"],"SYMSIZEBYTE":l["symbol_size_byte"],"SECSIZEBYTE":l["section_size_byte"],"BASEWORD":BASE,"RETWORD":RET,"NOPWORD":NOP}.items():s=s.replace(key,str(val))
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
