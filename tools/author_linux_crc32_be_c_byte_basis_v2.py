#!/usr/bin/env python3
"""Eight fixed GF(2) basis columns per generic supplied byte; no HIA data symbol."""
import argparse
from pathlib import Path
R=Path(__file__).resolve().parents[1]
OUT=R/"src/linux_crc32_be_c_byte_basis_v2.hepta"
NAMES=("native_linux_crc32_be_byte_value_v1","native_linux_crc32c_byte_value_v1")
MASK=(1<<32)-1
def recurrence(v,k):
 if k==0:
  v<<=24
  for _ in range(8):v=((v<<1)&MASK)^(0x04c11db7 if v>>31 else 0)
 else:
  for _ in range(8):v=(v>>1)^(0x82f63b78 if v&1 else 0)
 return v
def author():
 s="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+",".join(NAMES)+")\n"
 for k,name in enumerate(NAMES):
  s+=f'''fn {name}(seed:u32,octet:u8) -> (u32) effects(trap) entry(start)
block start(seed:u32,octet:u8)
  cv:u64 = int.cast(seed) {{"mode":"wrap"}}
  bv:u64 = int.cast(octet) {{"mode":"wrap"}}
  shift8:u64 = const() {{"value":8}}
  z:u64 = const() {{"value":0}}
'''
  if k==0:
   s+='''  shift24:u64 = const() {"value":24}
  index:u64 = int.shr.checked(cv,shift24)
  mixed:u64 = bit.xor(index,bv)
  shifted:u64 = int.shl.checked(cv,shift8)
  mask32:u64 = const() {"value":4294967295}
  top:u64 = bit.and(shifted,mask32)
'''
  else:s+='''  mixed:u64 = bit.xor(cv,bv)
  top:u64 = int.shr.checked(cv,shift8)
'''
  prev="top"
  for j in range(8):
   s+=f'  mask{j}:u64 = const() {{"value":{1<<j}}}\n  bit{j}:u64 = bit.and(mixed,mask{j})\n  set{j}:bool = compare.ne(bit{j},z)\n  basis{j}:u64 = const() {{"value":{recurrence(1<<j,k)}}}\n  col{j}:u64 = select(set{j},basis{j},z)\n  acc{j}:u64 = bit.xor({prev},col{j})\n';prev=f"acc{j}"
  s+=f'  result:u32 = int.cast({prev}) {{"mode":"wrap"}}\n  ret(result)\nend\n'
 return s.encode()
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");a=p.parse_args();v=author()
 if a.check:assert OUT.read_bytes()==v
 else:OUT.write_bytes(v)
