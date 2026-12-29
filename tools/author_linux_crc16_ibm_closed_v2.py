#!/usr/bin/env python3
"""Fixed IBM reflected CRC16 anonymous byte recurrence, closed GF(2) identity."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/"src/linux_crc16_ibm_closed_v2.hepta"
OLD="0c821a9962a6eb56a5646058e7faf8a07a44a51cb341fade5ede4cfa290c07cd"
def author(raw):
 assert hashlib.sha256(raw).hexdigest()==OLD
 return b'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_crc16_ibm_byte_value_v1)
fn native_linux_crc16_ibm_byte_value_v1(seed:u16,octet:u8) -> (u16) effects(trap) entry(start)
block start(seed:u16,octet:u8)
  s:u64 = int.cast(seed) {"mode":"wrap"}
  b:u64 = int.cast(octet) {"mode":"wrap"}
  mixed:u64 = bit.xor(s,b)
  mask:u64 = const() {"value":255}
  x:u64 = bit.and(mixed,mask)
  four:u64 = const() {"value":4}
  two:u64 = const() {"value":2}
  one:u64 = const() {"value":1}
  p4:u64 = int.shr.checked(x,four)
  f4:u64 = bit.xor(x,p4)
  p2:u64 = int.shr.checked(f4,two)
  f2:u64 = bit.xor(f4,p2)
  p1:u64 = int.shr.checked(f2,one)
  f1:u64 = bit.xor(f2,p1)
  parity:u64 = bit.and(f1,one)
  z:u64 = const() {"value":0}
  odd:bool = compare.ne(parity,z)
  poly:u64 = const() {"value":49153}
  add:u64 = select(odd,poly,z)
  six:u64 = const() {"value":6}
  seven:u64 = const() {"value":7}
  eight:u64 = const() {"value":8}
  x6:u64 = int.shl.checked(x,six)
  x7:u64 = int.shl.checked(x,seven)
  low:u64 = bit.xor(x6,x7)
  t:u64 = bit.xor(low,add)
  high:u64 = int.shr.checked(s,eight)
  y:u64 = bit.xor(high,t)
  result:u16 = int.cast(y) {"mode":"wrap"}
  ret(result)
end
'''
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--prior",type=Path,required=True);p.add_argument("--check",action="store_true");a=p.parse_args();v=author(a.prior.read_bytes())
 if a.check:assert OUT.read_bytes()==v
 else:OUT.write_bytes(v)
