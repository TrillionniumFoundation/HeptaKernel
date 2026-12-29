#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an ordinary HIA emitter for one fixed neutral immutable 256-byte data-only ELF object."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_rodata_object_v1.hepta'
SIZE=824;DATA_OFF=64;DATA_SIZE=256;SHOFF=440
def structural_template():
 # Only fixed neutral ELF structural fields are authored. The actual
 # data payload is never read here: the HIA executable emits it at runtime.
 b=bytearray(SIZE)
 b[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
 struct.pack_into('<HHIQQQIHHHHHH',b,16,1,62,1,0,0,SHOFF,0,64,0,0,64,6,4)
 struct.pack_into('<IBBHQQ',b,344,1,0x11,0,1,0,DATA_SIZE)
 b[368:387]=b'\0__ordinary_rodata\0'
 b[387:438]=b'\0.rodata\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 rows=[(0,)*10,(1,1,2,0,64,256,0,0,16,0),(9,2,0,0,320,48,3,1,8,24),(17,3,0,0,368,19,0,0,1,0),(25,3,0,0,387,51,0,0,1,0),(35,1,0,0,438,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIQQQQIIQQ',b,SHOFF+i*64,*row)
 assert b[DATA_OFF:DATA_OFF+DATA_SIZE]==bytes(DATA_SIZE)
 return b
def author():
 template=structural_template();words=[(i,int.from_bytes(template[i:i+8],'little')) for i in range(0,SIZE,8) if int.from_bytes(template[i:i+8],'little')]
 assert len(words)==38 and all(not DATA_OFF<=i<DATA_OFF+DATA_SIZE for i,_ in words)
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_rodata_object_v1)
fn native_hia_neutral_rodata_object_v1(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  s256:usize = const() {"value":256}
  s824:usize = const() {"value":824}
  sil:usize = buffer.len(input)
  sol:usize = buffer.len(out)
  sok1:bool = compare.eq(sil,s256)
  sok2:bool = compare.eq(sol,s824)
  sok:bool = bool.and(sok1,sok2)
  s0:u64 = const() {"value":0}
  branch sok clear(input,out,s0) invalid()
block clear(ci:readbuf,co:mutbuf,cj:u64)
  c0:u8 = const() {"value":0}
  c1:u64 = const() {"value":1}
  c824:u64 = const() {"value":824}
  cidx:usize = int.cast(cj) {"mode":"wrap"}
  _ = buffer.store(co,cidx,c0)
  cnext:u64 = int.add.wrap(cj,c1)
  cmore:bool = compare.lt(cnext,c824)
  branch cmore clear(ci,co,cnext) headers(ci,co)
block headers(hi:readbuf,ho:mutbuf)
  h0:u64 = call(ho) {"function":"header0"}
  h1:u64 = call(ho) {"function":"header1"}
  hz:u64 = const() {"value":0}
  jump copy(hi,ho,hz)
block copy(pi:readbuf,po:mutbuf,pj:u64)
  p1:u64 = const() {"value":1}
  p64:u64 = const() {"value":64}
  p256:u64 = const() {"value":256}
  psrc:usize = int.cast(pj) {"mode":"wrap"}
  pbyte:u8 = buffer.load(pi,psrc)
  pdst0:u64 = int.add.wrap(pj,p64)
  pdst:usize = int.cast(pdst0) {"mode":"wrap"}
  _ = buffer.store(po,pdst,pbyte)
  pnext:u64 = int.add.wrap(pj,p1)
  pmore:bool = compare.lt(pnext,p256)
  branch pmore copy(pi,po,pnext) done()
block done()
  result:u64 = const() {"value":824}
  ret(result)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''
 for k,items in enumerate((words[:19],words[19:])):
  s+=f'fn header{k}(out:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(out:mutbuf)\n'
  for i,(offset,value) in enumerate(items):
   s+=f'  offset{i}:u64 = const() {{"value":{offset}}}\n  word{i}:u64 = const() {{"value":{value}}}\n  status{i}:u64 = call(out,offset{i},word{i}) {{"function":"write8"}}\n'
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
'''
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
