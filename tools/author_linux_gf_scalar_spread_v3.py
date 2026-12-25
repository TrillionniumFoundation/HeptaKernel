#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exponent-zero follows existing zero-bit/zero-next path, with no scalar call."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_gf_scalar_spread_v2.hepta').read_text();assert sha(s.encode())=='05a36d37814a5799d0936b83a5a4574957fd901f3fe18f8a41fde354edf3f5b3';old='''  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  empty:bool = compare.eq(b,zero)
  branch empty done(one) loop(a,b,one)
block loop(l_a:u64,l_b:u64,l_v:u64)
  l_one:u64 = const() {"value":1}
  l_zero:u64 = const() {"value":0}
  l_bit:u64 = bit.and(l_b,l_one)
  l_hit:bool = compare.ne(l_bit,l_zero)''';new='''  one:u64 = const() {"value":1}
  jump loop(a,b,one)
block loop(l_a:u64,l_b:u64,l_v:u64)
  l_one:u64 = const() {"value":1}
  l_bit:u64 = bit.and(l_b,l_one)
  l_hit:bool = compare.eq(l_bit,l_one)''';assert s.count(old)==1;s=s.replace(old,new);path=R/'src/linux_gf_scalar_spread_v3.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
