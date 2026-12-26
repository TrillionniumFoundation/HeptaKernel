#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent anonymous i386 two-argument scalar form emitter (fixed op enum)."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_binary_object_v1.hepta'
OPS=[bytes.fromhex(i) for i in ('01c8','29c8','31c8','21c8','09c8','0fafc1','d3e0','d3e8','d3c0','d3c8','39c80f92c00fb6c0','39c80f94c00fb6c0','39c80f97c00fb6c0')]
def structure():
 strings=b'\0native_hia_neutral_i386_binary_v1\0';shstrings=b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 stroff=116;shstroff=stroff+len(strings);noteoff=shstroff+len(shstrings);shoff=(noteoff+3)&~3;b=bytearray(shoff+6*40)
 b[:16]=b'\x7fELF\x01\x01\x01'+bytes(9)
 struct.pack_into('<HHIIIIIHHHHHH',b,16,1,3,1,0,0,shoff,0,52,0,0,40,6,4)
 b[64:72]=bytes.fromhex('8b4424048b4c2408')
 b[80:84]=bytes.fromhex('909090c3')
 struct.pack_into('<IIIBBH',b,100,1,0,20,0x12,0,1)
 b[stroff:shstroff]=strings;b[shstroff:noteoff]=shstrings
 rows=[(0,)*10,(1,1,6,0,64,20,0,0,16,0),(7,2,0,0,84,32,3,1,4,16),(15,3,0,0,stroff,len(strings),0,0,1,0),(23,3,0,0,shstroff,len(shstrings),0,0,1,0),(33,1,0,0,noteoff,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIIIIIIIII',b,shoff+40*i,*row)
 return b
def author():
 template=structure();total=len(template);padding=(-total)%8;b=template+bytes(padding);words=[(i,int.from_bytes(b[i:i+8],'little')) for i in range(0,total,8) if int.from_bytes(b[i:i+8],'little')];assert not any(i+8>total for i,_ in words)
 groups=[words[i:i+14] for i in range(0,len(words),14)]
 s=f'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_i386_binary_object_v1)
fn native_hia_neutral_i386_binary_object_v1(mode:u64,out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(mode:u64,out:mutbuf)
  max:u64 = const() {{"value":{len(OPS)}}}
  need:usize = const() {{"value":{total}}}
  ol:usize = buffer.len(out)
  a:bool = compare.lt(mode,max)
  b:bool = compare.eq(ol,need)
  ab:bool = bool.and(a,b)
  z:u64 = const() {{"value":0}}
  branch ab clear(mode,out,z) bad()
block clear(cm:u64,co:mutbuf,cj:u64)
  c0:u8 = const() {{"value":0}}
  c1:u64 = const() {{"value":1}}
  ct:u64 = const() {{"value":{total}}}
  cx:usize = int.cast(cj) {{"mode":"wrap"}}
  _ = buffer.store(co,cx,c0)
  cn:u64 = int.add.wrap(cj,c1)
  more:bool = compare.lt(cn,ct)
  branch more clear(cm,co,cn) heads(cm,co)
block heads(hm:u64,ho:mutbuf)
'''
 for k in range(len(groups)):s+=f'  h{k}:u64 = call(ho) {{"function":"header{k}"}}\n'
 s+=f'''  op:u64 = call(hm) {{"function":"selectop"}}
  offset:u64 = const() {{"value":72}}
  written:u64 = call(ho,offset,op) {{"function":"write8"}}
  result:u64 = const() {{"value":{total}}}
  ret(result)
block bad()
  err:u64 = const() {{"value":9223372036854775808}}
  ret(err)
end
fn selectop(mode:u64) -> (u64) effects(trap) entry(start)
block start(mode:u64)
  jump choice0(mode)
'''
 for k,op in enumerate(OPS):
  word=int.from_bytes(op+b'\x90'*(8-len(op)),'little')
  if k<len(OPS)-1:
   s+=f'block choice{k}(m{k}:u64)\n  k{k}:u64 = const() {{"value":{k}}}\n  eq{k}:bool = compare.eq(m{k},k{k})\n  branch eq{k} result{k}() choice{k+1}(m{k})\n'
  else:s+=f'block choice{k}(m{k}:u64)\n  jump result{k}()\n'
  s+=f'block result{k}()\n  r{k}:u64 = const() {{"value":{word}}}\n  ret(r{k})\n'
 s+='end\n'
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
