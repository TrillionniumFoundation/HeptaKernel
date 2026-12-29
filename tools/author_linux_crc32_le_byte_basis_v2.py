#!/usr/bin/env python3
"""Fixed anonymous GF(2) column basis for the reflected IEEE 32-bit recurrence."""
import argparse
from pathlib import Path
R=Path(__file__).resolve().parents[1]
OUT=R/"src/linux_crc32_le_byte_basis_v2.hepta"
POLY=0xedb88320
def recurrence(v):
 for _ in range(8):v=(v>>1)^(POLY if v&1 else 0)
 return v
def author():
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_blk_crc32_le_byte_scalar_v1)
fn native_linux_blk_crc32_le_byte_scalar_v1(crc:u32,octet:u8) -> (u32) effects(trap) entry(start)
block start(crc:u32,octet:u8)
  cv:u64 = int.cast(crc) {"mode":"wrap"}
  bv:u64 = int.cast(octet) {"mode":"wrap"}
  mixed:u64 = bit.xor(cv,bv)
  shift8:u64 = const() {"value":8}
  top:u64 = int.shr.checked(cv,shift8)
  z:u64 = const() {"value":0}
'''
 prev="top"
 for j in range(8):
  s+=f'  mask{j}:u64 = const() {{"value":{1<<j}}}\n  bit{j}:u64 = bit.and(mixed,mask{j})\n  set{j}:bool = compare.ne(bit{j},z)\n  basis{j}:u64 = const() {{"value":{recurrence(1<<j)}}}\n  col{j}:u64 = select(set{j},basis{j},z)\n  acc{j}:u64 = bit.xor({prev},col{j})\n'
  prev=f"acc{j}"
 s+=f'  result:u32 = int.cast({prev}) {{"mode":"wrap"}}\n  ret(result)\nend\n'
 return s.encode()
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");a=p.parse_args();v=author()
 if a.check:assert OUT.read_bytes()==v
 else:OUT.write_bytes(v)
