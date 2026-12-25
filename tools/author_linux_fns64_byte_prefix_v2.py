#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous kth-set-bit index using byte cumulative counts, exact original low-rank fallback."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(x):return hashlib.sha256(x).hexdigest()
def generate():
    s=(R/'src/linux_scalar_parity_fns_values_v1.hepta').read_text()
    assert sha(s.encode())=='dfe0ae79ae77f9e17fc1814b6457eaa1580096bbf9563e4b287c230ea1b01f96'
    i=s.index('fn native_linux_fns64_value_v1(')
    s=s[:i]+'''fn native_linux_fns64_value_v1(word:u64,n:u64) -> (u64) effects(trap) entry(start)
block start(word:u64,n:u64)
  mask:u64 = const() {"value":4294967295}
  count:u64 = bit.and(n,mask)
  zero:u64 = const() {"value":0}
  eight:u64 = const() {"value":8}
  large:bool = compare.ge(count,eight)
  branch large prefix(word,count) loop(word,count,zero)
block prefix(pw:u64,pn:u64)
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  four:u64 = const() {"value":4}
  z:u64 = const() {"value":0}
  m1:u64 = const() {"value":6148914691236517205}
  m2:u64 = const() {"value":3689348814741910323}
  m3:u64 = const() {"value":1085102592571150095}
  m4:u64 = const() {"value":72340172838076673}
  fiftysix:u64 = const() {"value":56}
  r1:u64 = int.shr.checked(pw,one)
  a1:u64 = bit.and(r1,m1)
  v1:u64 = int.sub.wrap(pw,a1)
  a2:u64 = bit.and(v1,m2)
  r2:u64 = int.shr.checked(v1,two)
  b2:u64 = bit.and(r2,m2)
  v2:u64 = int.add.wrap(a2,b2)
  r3:u64 = int.shr.checked(v2,four)
  v3:u64 = int.add.wrap(v2,r3)
  byte_counts:u64 = bit.and(v3,m3)
  sums:u64 = int.mul.wrap(byte_counts,m4)
  total:u64 = int.shr.checked(sums,fiftysix)
  exists:bool = compare.lt(pn,total)
  branch exists scan_byte(pw,pn,sums,z,z) absent()
block scan_byte(bw:u64,bn:u64,bs:u64,bprev:u64,bbase:u64)
  byte_mask:u64 = const() {"value":255}
  curr:u64 = bit.and(bs,byte_mask)
  hit:bool = compare.lt(bn,curr)
  branch hit select_byte(bw,bn,bprev,bbase) next_byte(bw,bn,bs,curr,bbase)
block next_byte(nw:u64,nn:u64,ns:u64,nprev:u64,nbase:u64)
  eight1:u64 = const() {"value":8}
  remword:u64 = int.shr.checked(nw,eight1)
  remsum:u64 = int.shr.checked(ns,eight1)
  base2:u64 = int.add.wrap(nbase,eight1)
  jump scan_byte(remword,nn,remsum,nprev,base2)
block select_byte(sw0:u64,sn0:u64,sprev:u64,sbase0:u64)
  byte_mask1:u64 = const() {"value":255}
  only_byte:u64 = bit.and(sw0,byte_mask1)
  local_n:u64 = int.sub.wrap(sn0,sprev)
  jump loop(only_byte,local_n,sbase0)
block loop(lw:u64,ln:u64,lb:u64)
  z2:u64 = const() {"value":0}
  live:bool = compare.ne(lw,z2)
  branch live check(lw,ln,lb) absent()
block check(cw:u64,cn:u64,cb:u64)
  z3:u64 = const() {"value":0}
  more:bool = compare.ne(cn,z3)
  branch more clear(cw,cn,cb) found(cw,cb)
block clear(sw:u64,sn:u64,sb:u64)
  one1:u64 = const() {"value":1}
  prev:u64 = int.sub.wrap(sw,one1)
  nextword:u64 = bit.and(sw,prev)
  nextn:u64 = int.sub.wrap(sn,one1)
  jump loop(nextword,nextn,sb)
block found(fw:u64,fb:u64)
  bit:u64 = call(fw) {"function":"native_linux_ffs64_nonzero_v1"}
  result:u64 = int.add.wrap(bit,fb)
  ret(result)
block absent()
  none:u64 = const() {"value":64}
  ret(none)
end
'''
    return s
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_fns64_byte_prefix_v2.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(sha(s.encode()))
if __name__=='__main__':main()
