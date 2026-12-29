#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an independent HIA emitter for two fixed anonymous i386 scalar arithmetic forms."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_scalar_object_v1.hepta'
def structure():
 strings=b'\0native_hia_neutral_i386_value_v1\0';shstrings=b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 stroff=108;shstroff=stroff+len(strings);noteoff=shstroff+len(shstrings);shoff=(noteoff+3)&~3;b=bytearray(shoff+6*40)
 b[:16]=b'\x7fELF\x01\x01\x01'+bytes(9)
 struct.pack_into('<HHIIIIIHHHHHH',b,16,1,3,1,0,0,shoff,0,52,0,0,40,6,4)
 # Fixed ordinary cdecl form: load scalar argument, either ADD EAX,imm32 or XOR EAX,imm32, return.
 b[64:74]=bytes([0x8b,0x44,0x24,0x04,0,0,0,0,0,0xc3])
 struct.pack_into('<IIIBBH',b,92,1,0,10,0x12,0,1)
 b[stroff:shstroff]=strings;b[shstroff:noteoff]=shstrings
 rows=[(0,)*10,(1,1,6,0,64,10,0,0,16,0),(7,2,0,0,76,32,3,1,4,16),(15,3,0,0,stroff,len(strings),0,0,1,0),(23,3,0,0,shstroff,len(shstrings),0,0,1,0),(33,1,0,0,noteoff,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIIIIIIIII',b,shoff+40*i,*row)
 return b
def author():
 template=structure();total=len(template);padding=(-total)%8
 b=template+bytes(padding);words=[(i,int.from_bytes(b[i:i+8],'little')) for i in range(0,total,8) if int.from_bytes(b[i:i+8],'little')]
 assert not any(i+8>total for i,_ in words)
 groups=[words[i:i+16] for i in range(0,len(words),16)]
 s=f'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_i386_scalar_object_v1)
fn native_hia_neutral_i386_scalar_object_v1(mode:u64,imm:u64,out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(mode:u64,imm:u64,out:mutbuf)
  two:u64 = const() {{"value":2}}
  max:u64 = const() {{"value":4294967296}}
  need:usize = const() {{"value":{total}}}
  ol:usize = buffer.len(out)
  a:bool = compare.lt(mode,two)
  b:bool = compare.lt(imm,max)
  c:bool = compare.eq(ol,need)
  ab:bool = bool.and(a,b)
  abc:bool = bool.and(ab,c)
  z:u64 = const() {{"value":0}}
  branch abc clear(mode,imm,out,z) bad()
block clear(cm:u64,ci:u64,co:mutbuf,cj:u64)
  c0:u8 = const() {{"value":0}}
  c1:u64 = const() {{"value":1}}
  ct:u64 = const() {{"value":{total}}}
  cx:usize = int.cast(cj) {{"mode":"wrap"}}
  _ = buffer.store(co,cx,c0)
  cn:u64 = int.add.wrap(cj,c1)
  more:bool = compare.lt(cn,ct)
  branch more clear(cm,ci,co,cn) heads(cm,ci,co)
block heads(hm:u64,hi:u64,ho:mutbuf)
'''
 for k in range(len(groups)):s+=f'  h{k}:u64 = call(ho) {{"function":"header{k}"}}\n'
 s+=f'''  h48:u64 = const() {{"value":48}}
  h5:u64 = const() {{"value":5}}
  hdelta:u64 = int.mul.wrap(hm,h48)
  hop:u64 = int.add.wrap(h5,hdelta)
  hb:u8 = int.cast(hop) {{"mode":"wrap"}}
  hat:usize = const() {{"value":68}}
  _ = buffer.store(ho,hat,hb)
  hz:u64 = const() {{"value":0}}
  jump immediate(ho,hi,hz)
block immediate(io:mutbuf,iv:u64,ij:u64)
  i1:u64 = const() {{"value":1}}
  i4:u64 = const() {{"value":4}}
  i8:u64 = const() {{"value":8}}
  i69:u64 = const() {{"value":69}}
  ishift:u64 = int.mul.wrap(ij,i8)
  ip:u64 = int.shr.checked(iv,ishift)
  ibyte:u8 = int.cast(ip) {{"mode":"wrap"}}
  iat:u64 = int.add.wrap(i69,ij)
  idx:usize = int.cast(iat) {{"mode":"wrap"}}
  _ = buffer.store(io,idx,ibyte)
  inext:u64 = int.add.wrap(ij,i1)
  imore:bool = compare.lt(inext,i4)
  branch imore immediate(io,iv,inext) done()
block done()
  res:u64 = const() {{"value":{total}}}
  ret(res)
block bad()
  err:u64 = const() {{"value":9223372036854775808}}
  ret(err)
end
'''
 for k,items in enumerate(groups):
  s+=f'fn header{k}(out:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(out:mutbuf)\n'
  for i,(off,val) in enumerate(items):s+=f'  at{i}:u64 = const() {{"value":{off}}}\n  v{i}:u64 = const() {{"value":{val}}}\n  r{i}:u64 = call(out,at{i},v{i}) {{"function":"write8"}}\n'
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
