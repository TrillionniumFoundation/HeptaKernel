#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous ordinary i386 external direct-call relocation emitter."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_call_object_v1.hepta'
def structure():
 names=b'\0native_hia_neutral_i386_call_v1\0native_hia_neutral_i386_chain_v1\0'
 shnames=b'\0.text\0.rel.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 stroff=144;shstroff=stroff+len(names);noteoff=shstroff+len(shnames);shoff=(noteoff+3)&~3;b=bytearray(shoff+7*40)
 b[:16]=b'\x7fELF\x01\x01\x01'+bytes(9);struct.pack_into('<HHIIIIIHHHHHH',b,16,1,3,1,0,0,shoff,0,52,0,0,40,7,5)
 b[64:85]=bytes.fromhex('83ec08ff74240ce8fcffffff83c40c3500000000c3')
 struct.pack_into('<II',b,88,8,(2<<8)|2)
 struct.pack_into('<IIIBBH',b,112,1,0,21,0x12,0,1)
 struct.pack_into('<IIIBBH',b,128,names.index(b'native_hia_neutral_i386_chain_v1'),0,0,0x10,0,0)
 b[stroff:shstroff]=names;b[shstroff:noteoff]=shnames
 rows=[(0,)*10,(shnames.index(b'.text'),1,6,0,64,21,0,0,16,0),(shnames.index(b'.rel.text'),9,0x40,0,88,8,3,1,4,8),(shnames.index(b'.symtab'),2,0,0,96,48,4,1,4,16),(shnames.index(b'.strtab'),3,0,0,stroff,len(names),0,0,1,0),(shnames.index(b'.shstrtab'),3,0,0,shstroff,len(shnames),0,0,1,0),(shnames.index(b'.note.GNU-stack'),1,0,0,noteoff,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIIIIIIIII',b,shoff+40*i,*row)
 return b
def author():
 b=structure();total=len(b);b+=bytes((-total)%8);words=[(i,int.from_bytes(b[i:i+8],'little')) for i in range(0,total,8) if int.from_bytes(b[i:i+8],'little')];assert not any(i+8>total for i,_ in words)
 groups=[words[i:i+13] for i in range(0,len(words),13)]
 s=f'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_i386_call_object_v1)
fn native_hia_neutral_i386_call_object_v1(imm:u64,out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(imm:u64,out:mutbuf)
  max:u64 = const() {{"value":4294967296}}
  need:usize = const() {{"value":{total}}}
  olen:usize = buffer.len(out)
  a:bool = compare.lt(imm,max)
  b:bool = compare.eq(olen,need)
  ok:bool = bool.and(a,b)
  z:u64 = const() {{"value":0}}
  branch ok clear(imm,out,z) bad()
block clear(ci:u64,co:mutbuf,cj:u64)
  c0:u8 = const() {{"value":0}}
  c1:u64 = const() {{"value":1}}
  ct:u64 = const() {{"value":{total}}}
  pos:usize = int.cast(cj) {{"mode":"wrap"}}
  _ = buffer.store(co,pos,c0)
  cn:u64 = int.add.wrap(cj,c1)
  more:bool = compare.lt(cn,ct)
  branch more clear(ci,co,cn) heads(ci,co)
block heads(hi:u64,ho:mutbuf)
'''
 for k in range(len(groups)):s+=f'  h{k}:u64 = call(ho) {{"function":"header{k}"}}\n'
 s+=f'''  hz:u64 = const() {{"value":0}}
  jump immediate(ho,hi,hz)
block immediate(io:mutbuf,iv:u64,ij:u64)
  one:u64 = const() {{"value":1}}
  four:u64 = const() {{"value":4}}
  eight:u64 = const() {{"value":8}}
  base:u64 = const() {{"value":80}}
  shift:u64 = int.mul.wrap(ij,eight)
  raw:u64 = int.shr.checked(iv,shift)
  byte:u8 = int.cast(raw) {{"mode":"wrap"}}
  pos2:u64 = int.add.wrap(base,ij)
  dst:usize = int.cast(pos2) {{"mode":"wrap"}}
  _ = buffer.store(io,dst,byte)
  nxt:u64 = int.add.wrap(ij,one)
  more2:bool = compare.lt(nxt,four)
  branch more2 immediate(io,iv,nxt) done()
block done()
  result:u64 = const() {{"value":{total}}}
  ret(result)
block bad()
  err:u64 = const() {{"value":9223372036854775808}}
  ret(err)
end
'''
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
