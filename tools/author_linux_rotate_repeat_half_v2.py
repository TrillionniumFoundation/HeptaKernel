#!/usr/bin/env python3
"""Bounded ordinary unsigned ROR8/16/32 duplicate-word expression."""
import argparse,hashlib,re
from pathlib import Path
OLD='716872a9a3e57e09a845016ebc177927702209e7f3b7f304a3b8c5aa8f0e2519'
def author(raw):
 assert hashlib.sha256(raw).hexdigest()==OLD
 s=raw.decode()
 for w in (8,16,32):
  new=f'''fn native_linux_ror{w}_v1(value:u64,shift:u64) -> (u64) effects(trap) entry(start)
block start(value:u64,shift:u64)
  width_mask:u64 = const() {{"value":{(1<<w)-1}}}
  shift_mask:u64 = const() {{"value":{w-1}}}
  width:u64 = const() {{"value":{w}}}
  word:u64 = bit.and(value,width_mask)
  amount:u64 = bit.and(shift,shift_mask)
  upper:u64 = int.shl.checked(word,width)
  duplicated:u64 = bit.or(upper,word)
  right:u64 = int.shr.checked(duplicated,amount)
  result:u64 = bit.and(right,width_mask)
  ret(result)
end
'''
  pattern=rf'^fn native_linux_ror{w}_v1\(.*?^end\n'
  s,n=re.subn(pattern,lambda _:new,s,flags=re.M|re.S);assert n==1
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--prior',required=True,type=Path);p.add_argument('--output',required=True,type=Path);p.add_argument('--check',action='store_true');a=p.parse_args();b=author(a.prior.read_bytes())
 if a.check:assert a.output.read_bytes()==b
 else:a.output.write_bytes(b)
