#!/usr/bin/env python3
"""Fixed low-byte scalar parity XOR fold, unchanged original FNS body."""
import argparse,hashlib
from pathlib import Path
OLD='dfe0ae79ae77f9e17fc1814b6457eaa1580096bbf9563e4b287c230ea1b01f96'
def author(raw):
 assert hashlib.sha256(raw).hexdigest()==OLD
 a=raw.index(b'fn native_linux_parity8_value_v1(');z=raw.index(b'fn native_linux_fns64_value_v1(')
 new=b'''fn native_linux_parity8_value_v1(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  four:u64 = const() {"value":4}
  two:u64 = const() {"value":2}
  one:u64 = const() {"value":1}
  upper:u64 = int.shr.checked(value,four)
  fold4:u64 = bit.xor(value,upper)
  mid:u64 = int.shr.checked(fold4,two)
  fold2:u64 = bit.xor(fold4,mid)
  low:u64 = int.shr.checked(fold2,one)
  fold1:u64 = bit.xor(fold2,low)
  result:u64 = bit.and(fold1,one)
  ret(result)
end
'''
 return raw[:a]+new+raw[z:]
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--prior',required=True,type=Path);p.add_argument('--output',required=True,type=Path);p.add_argument('--check',action='store_true');a=p.parse_args();b=author(a.prior.read_bytes())
 if a.check:assert a.output.read_bytes()==b
 else:a.output.write_bytes(b)
