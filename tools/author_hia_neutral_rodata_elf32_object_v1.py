#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an ordinary HIA emitter for one fixed neutral immutable 256-byte data-only ELF32 i386 object."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_rodata_elf32_object_v1.hepta'
SIZE=664;DATA_OFF=64;DATA_SIZE=256;SHOFF=424
def structural_template():
 # Fixed ELF32 little-endian i386 ET_REL container only.
 # The immutable payload is emitted by the host-native HIA callable at runtime.
 b=bytearray(SIZE)
 b[:16]=b'\x7fELF\x01\x01\x01'+bytes(9)
 struct.pack_into('<HHIIIIIHHHHHH',b,16,1,3,1,0,0,SHOFF,0,52,0,0,40,6,4)
 struct.pack_into('<IIIBBH',b,336,1,0,DATA_SIZE,0x11,0,1)
 b[352:371]=b'\0__ordinary_rodata\0'
 b[371:422]=b'\0.rodata\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 rows=[(0,)*10,(1,1,2,0,64,256,0,0,16,0),(9,2,0,0,320,32,3,1,4,16),
       (17,3,0,0,352,19,0,0,1,0),(25,3,0,0,371,51,0,0,1,0),(35,1,0,0,422,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIIIIIIIII',b,SHOFF+i*40,*row)
 assert len(b)==SIZE and b[DATA_OFF:DATA_OFF+DATA_SIZE]==bytes(DATA_SIZE)
 return b
def author():
 template=structural_template();words=[(i,int.from_bytes(template[i:i+8],'little')) for i in range(0,SIZE,8) if int.from_bytes(template[i:i+8],'little')]
 assert all(not DATA_OFF<=i<DATA_OFF+DATA_SIZE for i,_ in words)
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_rodata_elf32_object_v1)
fn native_hia_neutral_rodata_elf32_object_v1(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  s256:usize = const() {"value":256}
  s664:usize = const() {"value":664}
  sil:usize = buffer.len(input)
  sol:usize = buffer.len(out)
  sok1:bool = compare.eq(sil,s256)
  sok2:bool = compare.eq(sol,s664)
  sok:bool = bool.and(sok1,sok2)
  s0:u64 = const() {"value":0}
  branch sok clear(input,out,s0) invalid()
block clear(ci:readbuf,co:mutbuf,cj:u64)
  c0:u8 = const() {"value":0}
  c1:u64 = const() {"value":1}
  c664:u64 = const() {"value":664}
  cidx:usize = int.cast(cj) {"mode":"wrap"}
  _ = buffer.store(co,cidx,c0)
  cnext:u64 = int.add.wrap(cj,c1)
  cmore:bool = compare.lt(cnext,c664)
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
  result:u64 = const() {"value":664}
  ret(result)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''
 for k,items in enumerate((words[:len(words)//2],words[len(words)//2:])):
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
