#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""A bounded degree-reduction recurrence reuses the two identical mathematical rounds."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
RED='''fn gf_reduce15(a:u64) -> (u64) effects(trap) entry(start)
block start(a:u64)
  jump loop(a)
block loop(l_value:u64)
  l_eight:u64 = const() {"value":8}
  l_zero:u64 = const() {"value":0}
  l_high:u64 = int.shr.checked(l_value,l_eight)
  l_more:bool = compare.ne(l_high,l_zero)
  branch l_more reduce(l_value,l_high) done(l_value)
block reduce(r_value:u64,r_high:u64)
  r2:u64 = const() {"value":2}
  r3:u64 = const() {"value":3}
  r4:u64 = const() {"value":4}
  r255:u64 = const() {"value":255}
  low:u64 = bit.and(r_value,r255)
  h2:u64 = int.shl.checked(r_high,r2)
  h3:u64 = int.shl.checked(r_high,r3)
  h4:u64 = int.shl.checked(r_high,r4)
  x0:u64 = bit.xor(low,r_high)
  x1:u64 = bit.xor(h2,h3)
  x2:u64 = bit.xor(x0,x1)
  reduced:u64 = bit.xor(x2,h4)
  jump loop(reduced)
block done(d_value:u64)
  ret(d_value)
end
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_gf_scalar_spread_v1.hepta').read_text();assert sha(s.encode())=='10d930fee3393b0360c18657325a7916c0bf39876cc4f219d8f2cdbaee44e46a';start=s.index('fn gf_reduce15(');end=s.index('\nend\n',start)+5;s=s[:start]+RED+s[end:];path=R/'src/linux_gf_scalar_spread_v2.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
