#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an independent four neutral immutable data object ELF64 emitter."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_rodata_multi_v1.hepta'
NAMES=['__ordinary_data_a','__ordinary_data_b','__ordinary_data_c','__ordinary_data_d']
SIZES=[17,17,256,256];OFFSETS=[0,32,64,320]
def structural_template():
 strings=b'\0';name_offsets=[]
 for n in NAMES:name_offsets.append(len(strings));strings+=n.encode()+b'\0'
 shstrings=b'\0.rodata\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 str_off=760;shstr_off=str_off+len(strings);note_off=shstr_off+len(shstrings);shoff=(note_off+7)&~7;b=bytearray(shoff+6*64)
 b[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
 struct.pack_into('<HHIQQQIHHHHHH',b,16,1,62,1,0,0,shoff,0,64,0,0,64,6,4)
 for i,(n,off,size) in enumerate(zip(name_offsets,OFFSETS,SIZES),1):struct.pack_into('<IBBHQQ',b,640+24*i,n,0x11,0,1,off,size)
 b[str_off:shstr_off]=strings;b[shstr_off:note_off]=shstrings
 rows=[(0,)*10,(1,1,2,0,64,576,0,0,32,0),(9,2,0,0,640,120,3,1,8,24),(17,3,0,0,str_off,len(strings),0,0,1,0),(25,3,0,0,shstr_off,len(shstrings),0,0,1,0),(35,1,0,0,note_off,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIQQQQIIQQ',b,shoff+i*64,*row)
 assert b[64:640]==bytes(576)
 return b
def author():
 template=structural_template();total=len(template);words=[(i,int.from_bytes(template[i:i+8],'little')) for i in range(0,total,8) if int.from_bytes(template[i:i+8],'little')]
 assert all(not 64<=i<640 for i,_ in words)
 groups=[words[i:i+14] for i in range(0,len(words),14)]
 s=f'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_rodata_multi_v1)
fn native_hia_neutral_rodata_multi_v1(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  wantin:usize = const() {{"value":546}}
  wantout:usize = const() {{"value":{total}}}
  il:usize = buffer.len(input)
  ol:usize = buffer.len(out)
  a:bool = compare.eq(il,wantin)
  b:bool = compare.eq(ol,wantout)
  both:bool = bool.and(a,b)
  z:u64 = const() {{"value":0}}
  branch both clear(input,out,z) invalid()
block clear(ci:readbuf,co:mutbuf,cj:u64)
  c0:u8 = const() {{"value":0}}
  c1:u64 = const() {{"value":1}}
  ct:u64 = const() {{"value":{total}}}
  cx:usize = int.cast(cj) {{"mode":"wrap"}}
  _ = buffer.store(co,cx,c0)
  cn:u64 = int.add.wrap(cj,c1)
  cm:bool = compare.lt(cn,ct)
  branch cm clear(ci,co,cn) headers(ci,co)
block headers(hi:readbuf,ho:mutbuf)
'''
 for k in range(len(groups)):s+=f'  h{k}:u64 = call(ho) {{"function":"header{k}"}}\n'
 s+=f'''  hz:u64 = const() {{"value":0}}
  jump copy(hi,ho,hz)
block copy(pi:readbuf,po:mutbuf,pj:u64)
  p17:u64 = const() {{"value":17}}
  p34:u64 = const() {{"value":34}}
  first:bool = compare.lt(pj,p17)
  second:bool = compare.lt(pj,p34)
  branch first loc1(pi,po,pj) more(pi,po,pj,second)
block more(mi:readbuf,mo:mutbuf,mj:u64,ms:bool)
  branch ms loc2(mi,mo,mj) loc3(mi,mo,mj)
block loc1(ai:readbuf,ao:mutbuf,aj:u64)
  aoff:u64 = const() {{"value":64}}
  jump store(ai,ao,aj,aoff)
block loc2(bi:readbuf,bo:mutbuf,bj:u64)
  boff:u64 = const() {{"value":79}}
  jump store(bi,bo,bj,boff)
block loc3(di:readbuf,do:mutbuf,dj:u64)
  doff:u64 = const() {{"value":94}}
  jump store(di,do,dj,doff)
block store(si:readbuf,so:mutbuf,sj:u64,sbase:u64)
  ssrc:usize = int.cast(sj) {{"mode":"wrap"}}
  sb:u8 = buffer.load(si,ssrc)
  spos:u64 = int.add.wrap(sbase,sj)
  sdst:usize = int.cast(spos) {{"mode":"wrap"}}
  _ = buffer.store(so,sdst,sb)
  s1:u64 = const() {{"value":1}}
  s546:u64 = const() {{"value":546}}
  sn:u64 = int.add.wrap(sj,s1)
  sm:bool = compare.lt(sn,s546)
  branch sm copy(si,so,sn) done()
block done()
  result:u64 = const() {{"value":{total}}}
  ret(result)
block invalid()
  bad:u64 = const() {{"value":9223372036854775808}}
  ret(bad)
end
'''
 for k,items in enumerate(groups):
  s+=f'fn header{k}(out:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(out:mutbuf)\n'
  for j,(offset,value) in enumerate(items):
   s+=f'  at{j}:u64 = const() {{"value":{offset}}}\n  value{j}:u64 = const() {{"value":{value}}}\n  status{j}:u64 = call(out,at{j},value{j}) {{"function":"write8"}}\n'
  s+='  z:u64 = const() {"value":0}\n  ret(z)\nend\n'
 s+='''fn write8(out:mutbuf,at:u64,word:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,at:u64,word:u64)
  z:u64 = const() {"value":0}
  jump loop(out,at,word,z)
block loop(lo:mutbuf,la:u64,lw:u64,li:u64)
  l1:u64 = const() {"value":1}
  l8:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(li,l8)
  val:u64 = int.shr.checked(lw,shift)
  b:u8 = int.cast(val) {"mode":"wrap"}
  pos:u64 = int.add.wrap(la,li)
  idx:usize = int.cast(pos) {"mode":"wrap"}
  _ = buffer.store(lo,idx,b)
  next:u64 = int.add.wrap(li,l1)
  more:bool = compare.lt(next,l8)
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
