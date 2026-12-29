#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an independent neutral AMD64 ABI 8-scalar/2-register result object emitter."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_sysv_pair_object_v1.hepta'
CODE=bytes.fromhex('4889f84801f04801d04801c84c01c04c01c8480344240848034424104989fa4931f24931d24931ca4d31c24d31ca4c335424084c335424104c89d2c3')
PATCH=[(32,9),(35,9),(38,9),(41,9),(44,9),(47,11),(52,11)]
def structure():
 strings=b'\0native_hia_neutral_sysv_pair_v1\0';shstrings=b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 stroff=176;shstroff=stroff+len(strings);noteoff=shstroff+len(shstrings);shoff=(noteoff+7)&~7;b=bytearray(shoff+6*64)
 b[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
 struct.pack_into('<HHIQQQIHHHHHH',b,16,1,62,1,0,0,shoff,0,64,0,0,64,6,4)
 b[64:124]=CODE
 struct.pack_into('<IBBHQQ',b,152,1,0x12,0,1,0,60)
 b[stroff:shstroff]=strings;b[shstroff:noteoff]=shstrings
 rows=[(0,)*10,(1,1,6,0,64,60,0,0,16,0),(7,2,0,0,128,48,3,1,8,24),(15,3,0,0,stroff,len(strings),0,0,1,0),(23,3,0,0,shstroff,len(shstrings),0,0,1,0),(33,1,0,0,noteoff,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIQQQQIIQQ',b,shoff+64*i,*row)
 return b
def author():
 b=structure();total=len(b);words=[(i,int.from_bytes(b[i:i+8],'little')) for i in range(0,total,8) if int.from_bytes(b[i:i+8],'little')];groups=[words[i:i+13] for i in range(0,len(words),13)]
 s=f'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_sysv_pair_object_v1)
fn native_hia_neutral_sysv_pair_object_v1(mode:u64,out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(mode:u64,out:mutbuf)
  two:u64 = const() {{"value":2}}
  need:usize = const() {{"value":{total}}}
  ol:usize = buffer.len(out)
  a:bool = compare.lt(mode,two)
  b:bool = compare.eq(ol,need)
  ab:bool = bool.and(a,b)
  z:u64 = const() {{"value":0}}
  branch ab clear(mode,out,z) bad()
block clear(cm:u64,co:mutbuf,cj:u64)
  c0:u8 = const() {{"value":0}}
  c1:u64 = const() {{"value":1}}
  ct:u64 = const() {{"value":{total}}}
  ci:usize = int.cast(cj) {{"mode":"wrap"}}
  _ = buffer.store(co,ci,c0)
  cn:u64 = int.add.wrap(cj,c1)
  more:bool = compare.lt(cn,ct)
  branch more clear(cm,co,cn) heads(cm,co)
block heads(hm:u64,ho:mutbuf)
'''
 for k in range(len(groups)):s+=f'  h{k}:u64 = call(ho) {{"function":"header{k}"}}\n'
 s+='''  h1v:u64 = const() {"value":1}
  hp:bool = compare.eq(hm,h1v)
  branch hp patch(ho) done()
block patch(po:mutbuf)
'''
 for i,(at,val) in enumerate(PATCH):s+=f'  p{i}:usize = const() {{"value":{64+at}}}\n  v{i}:u8 = const() {{"value":{val}}}\n  _ = buffer.store(po,p{i},v{i})\n'
 s+=f'''  jump done()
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
