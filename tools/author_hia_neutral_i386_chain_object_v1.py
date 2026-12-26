#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded anonymous i386 u32 immediate expression-chain lowerer (0..16 records)."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_chain_object_v1.hepta'
OPCODES=[5,53,37,13,45] # add/xor/and/or/sub EAX,imm32
def structure():
 strings=b'\0native_hia_neutral_i386_chain_v1\0';shstrings=b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 stroff=184;shstroff=stroff+len(strings);noteoff=shstroff+len(shstrings);shoff=(noteoff+3)&~3;b=bytearray(shoff+6*40)
 b[:16]=b'\x7fELF\x01\x01\x01'+bytes(9)
 struct.pack_into('<HHIIIIIHHHHHH',b,16,1,3,1,0,0,shoff,0,52,0,0,40,6,4)
 b[64:68]=bytes.fromhex('8b442404');b[68:148]=bytes([0x90])*80;b[148]=0xc3
 struct.pack_into('<IIIBBH',b,168,1,0,85,0x12,0,1)
 b[stroff:shstroff]=strings;b[shstroff:noteoff]=shstrings
 rows=[(0,)*10,(1,1,6,0,64,85,0,0,16,0),(7,2,0,0,152,32,3,1,4,16),(15,3,0,0,stroff,len(strings),0,0,1,0),(23,3,0,0,shstroff,len(shstrings),0,0,1,0),(33,1,0,0,noteoff,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIIIIIIIII',b,shoff+40*i,*row)
 return b
def author():
 b=structure();total=len(b);padding=(-total)%8;b+=bytes(padding);words=[(i,int.from_bytes(b[i:i+8],'little')) for i in range(0,total,8) if int.from_bytes(b[i:i+8],'little')];assert not any(i+8>total for i,_ in words)
 groups=[words[i:i+12] for i in range(0,len(words),12)]
 s=f'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_i386_chain_object_v1)
fn native_hia_neutral_i386_chain_object_v1(count:u64,records:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(count:u64,records:readbuf,out:mutbuf)
  max:u64 = const() {{"value":17}}
  need:usize = const() {{"value":{total}}}
  five:u64 = const() {{"value":5}}
  bytes:u64 = int.mul.wrap(count,five)
  rlen0:usize = buffer.len(records)
  rlen:u64 = int.cast(rlen0) {{"mode":"wrap"}}
  olen:usize = buffer.len(out)
  a:bool = compare.lt(count,max)
  b:bool = compare.eq(bytes,rlen)
  c:bool = compare.eq(olen,need)
  ab:bool = bool.and(a,b)
  abc:bool = bool.and(ab,c)
  zero:u64 = const() {{"value":0}}
  branch abc verify_start(count,records,out,bytes) bad()
block verify_start(vc:u64,vr:readbuf,vo:mutbuf,vn:u64)
  vz:u64 = const() {{"value":0}}
  empty:bool = compare.eq(vc,vz)
  branch empty clear(vr,vo,vn,vz) verify(vr,vo,vn,vz)
block verify(ri:readbuf,ro:mutbuf,rn:u64,rj:u64)
  rpos:usize = int.cast(rj) {{"mode":"wrap"}}
  tag:u8 = buffer.load(ri,rpos)
  r5:u8 = const() {{"value":5}}
  good:bool = compare.lt(tag,r5)
  branch good advance(ri,ro,rn,rj) bad()
block advance(ai:readbuf,ao:mutbuf,an:u64,aj:u64)
  a5:u64 = const() {{"value":5}}
  anext:u64 = int.add.wrap(aj,a5)
  more:bool = compare.lt(anext,an)
  az:u64 = const() {{"value":0}}
  branch more verify(ai,ao,an,anext) clear(ai,ao,an,az)
block clear(ci:readbuf,co:mutbuf,cn:u64,cj:u64)
  c0:u8 = const() {{"value":0}}
  c1:u64 = const() {{"value":1}}
  ct:u64 = const() {{"value":{total}}}
  cx:usize = int.cast(cj) {{"mode":"wrap"}}
  _ = buffer.store(co,cx,c0)
  cnext:u64 = int.add.wrap(cj,c1)
  cm:bool = compare.lt(cnext,ct)
  branch cm clear(ci,co,cn,cnext) heads(ci,co,cn)
block heads(hi:readbuf,ho:mutbuf,hn:u64)
'''
 for k in range(len(groups)):s+=f'  h{k}:u64 = call(ho) {{"function":"header{k}"}}\n'
 s+=f'''  hz:u64 = const() {{"value":0}}
  he:bool = compare.eq(hn,hz)
  branch he done() emit_opcode(hi,ho,hn,hz)
block emit_opcode(ei:readbuf,eo:mutbuf,en:u64,ej:u64)
  epos:usize = int.cast(ej) {{"mode":"wrap"}}
  etag:u8 = buffer.load(ei,epos)
  eop:u8 = call(etag) {{"function":"opcode"}}
  e68:u64 = const() {{"value":68}}
  eout:u64 = int.add.wrap(e68,ej)
  edst:usize = int.cast(eout) {{"mode":"wrap"}}
  _ = buffer.store(eo,edst,eop)
  eone:u64 = const() {{"value":1}}
  jump immediate(ei,eo,en,ej,eone)
block immediate(ii:readbuf,io:mutbuf,ilen:u64,ij:u64,ik:u64)
  i68:u64 = const() {{"value":68}}
  i1:u64 = const() {{"value":1}}
  i5:u64 = const() {{"value":5}}
  ipos:u64 = int.add.wrap(ij,ik)
  isrc:usize = int.cast(ipos) {{"mode":"wrap"}}
  byte:u8 = buffer.load(ii,isrc)
  opos:u64 = int.add.wrap(ipos,i68)
  odst:usize = int.cast(opos) {{"mode":"wrap"}}
  _ = buffer.store(io,odst,byte)
  inext:u64 = int.add.wrap(ik,i1)
  imore:bool = compare.lt(inext,i5)
  branch imore immediate(ii,io,ilen,ij,inext) emit_next(ii,io,ilen,ij)
block emit_next(ni:readbuf,no:mutbuf,nn:u64,nj:u64)
  n5:u64 = const() {{"value":5}}
  nnext:u64 = int.add.wrap(nj,n5)
  more2:bool = compare.lt(nnext,nn)
  branch more2 emit_opcode(ni,no,nn,nnext) done()
block done()
  result:u64 = const() {{"value":{total}}}
  ret(result)
block bad()
  error:u64 = const() {{"value":9223372036854775808}}
  ret(error)
end
fn opcode(tag:u8) -> (u8) effects(trap) entry(start)
block start(tag:u8)
  jump choose0(tag)
'''
 for k,op in enumerate(OPCODES):
  if k<len(OPCODES)-1:s+=f'block choose{k}(t{k}:u8)\n  k{k}:u8 = const() {{"value":{k}}}\n  eq{k}:bool = compare.eq(t{k},k{k})\n  branch eq{k} ret{k}() choose{k+1}(t{k})\n'
  else:s+=f'block choose{k}(t{k}:u8)\n  jump ret{k}()\n'
  s+=f'block ret{k}()\n  r{k}:u8 = const() {{"value":{op}}}\n  ret(r{k})\n'
 s+='end\n'
 for k,items in enumerate(groups):
  s+=f'fn header{k}(out:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(out:mutbuf)\n'
  for j,(off,val) in enumerate(items):s+=f'  at{j}:u64 = const() {{"value":{off}}}\n  v{j}:u64 = const() {{"value":{val}}}\n  r{j}:u64 = call(out,at{j},v{j}) {{"function":"write8"}}\n'
  s+='  z:u64 = const() {"value":0}\n  ret(z)\nend\n'
 s+='''fn write8(out:mutbuf,at:u64,word:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,at:u64,word:u64)
  z:u64 = const() {"value":0}
  jump loop(out,at,word,z)
block loop(lo:mutbuf,la:u64,lw:u64,li:u64)
  one:u64 = const() {"value":1}
  eight:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(li,eight)
  raw:u64 = int.shr.checked(lw,shift)
  byte:u8 = int.cast(raw) {"mode":"wrap"}
  pos:u64 = int.add.wrap(la,li)
  idx:usize = int.cast(pos) {"mode":"wrap"}
  _ = buffer.store(lo,idx,byte)
  next:u64 = int.add.wrap(li,one)
  more:bool = compare.lt(next,eight)
  branch more loop(lo,la,lw,next) done()
block done()
  zz:u64 = const() {"value":0}
  ret(zz)
end
'''
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
