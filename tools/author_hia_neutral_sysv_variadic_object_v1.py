#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author fixed neutral AMD64 integer-only variadic count 0..8 with two-register result."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_sysv_variadic_object_v1.hepta'
CODE=bytes.fromhex('31c04883ff0877504885ff74484801f04883ff01743f4801d04883ff0274364801c84883ff03742d4c01c04883ff0474244c01c84883ff05741b48034424084883ff06741048034424104883ff077405480344241831d2c3ba01000000c3')
def structure():
 strings=b'\0native_hia_neutral_sysv_variadic_v1\0';shstrings=b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 stroff=208;shstroff=stroff+len(strings);noteoff=shstroff+len(shstrings);shoff=(noteoff+7)&~7;b=bytearray(shoff+6*64)
 b[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
 struct.pack_into('<HHIQQQIHHHHHH',b,16,1,62,1,0,0,shoff,0,64,0,0,64,6,4)
 b[64:64+94]=CODE;struct.pack_into('<IBBHQQ',b,184,1,0x12,0,1,0,94)
 b[stroff:shstroff]=strings;b[shstroff:noteoff]=shstrings
 rows=[(0,)*10,(1,1,6,0,64,94,0,0,16,0),(7,2,0,0,160,48,3,1,8,24),(15,3,0,0,stroff,len(strings),0,0,1,0),(23,3,0,0,shstroff,len(shstrings),0,0,1,0),(33,1,0,0,noteoff,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIQQQQIIQQ',b,shoff+64*i,*row)
 return b
def author():
 b=structure();total=len(b);words=[(i,int.from_bytes(b[i:i+8],'little')) for i in range(0,total,8) if int.from_bytes(b[i:i+8],'little')];groups=[words[i:i+12] for i in range(0,len(words),12)]
 s=f'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_sysv_variadic_object_v1)
fn native_hia_neutral_sysv_variadic_object_v1(out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf)
  need:usize = const() {{"value":{total}}}
  ol:usize = buffer.len(out)
  ok:bool = compare.eq(ol,need)
  z:u64 = const() {{"value":0}}
  branch ok clear(out,z) bad()
block clear(co:mutbuf,cj:u64)
  c0:u8 = const() {{"value":0}}
  c1:u64 = const() {{"value":1}}
  ct:u64 = const() {{"value":{total}}}
  ci:usize = int.cast(cj) {{"mode":"wrap"}}
  _ = buffer.store(co,ci,c0)
  cn:u64 = int.add.wrap(cj,c1)
  more:bool = compare.lt(cn,ct)
  branch more clear(co,cn) heads(co)
block heads(ho:mutbuf)
'''
 for k in range(len(groups)):s+=f'  h{k}:u64 = call(ho) {{"function":"header{k}"}}\n'
 s+=f'''  result:u64 = const() {{"value":{total}}}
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
