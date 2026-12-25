#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Ordinary anonymous scalar GF(2^8): exact spaced coefficient product and square."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
NEW='''fn gf_spread(a:u64) -> (u64) effects(trap) entry(start)
block start(a:u64)
  s12:u64 = const() {"value":12}
  s6:u64 = const() {"value":6}
  s3:u64 = const() {"value":3}
  m1:u64 = const() {"value":983055}
  m2:u64 = const() {"value":50529027}
  m3:u64 = const() {"value":286331153}
  x1:u64 = int.shl.checked(a,s12)
  o1:u64 = bit.or(a,x1)
  v1:u64 = bit.and(o1,m1)
  x2:u64 = int.shl.checked(v1,s6)
  o2:u64 = bit.or(v1,x2)
  v2:u64 = bit.and(o2,m2)
  x3:u64 = int.shl.checked(v2,s3)
  o3:u64 = bit.or(v2,x3)
  v3:u64 = bit.and(o3,m3)
  ret(v3)
end
fn gf_reduce15(a:u64) -> (u64) effects(trap) entry(start)
block start(a:u64)
  r2:u64 = const() {"value":2}
  r3:u64 = const() {"value":3}
  r4:u64 = const() {"value":4}
  r8:u64 = const() {"value":8}
  r255:u64 = const() {"value":255}
  h:u64 = int.shr.checked(a,r8)
  low:u64 = bit.and(a,r255)
  h2:u64 = int.shl.checked(h,r2)
  h3:u64 = int.shl.checked(h,r3)
  h4:u64 = int.shl.checked(h,r4)
  x0:u64 = bit.xor(low,h)
  x1:u64 = bit.xor(h2,h3)
  x2:u64 = bit.xor(x0,x1)
  reduced:u64 = bit.xor(x2,h4)
  high:u64 = int.shr.checked(reduced,r8)
  lo:u64 = bit.and(reduced,r255)
  high2:u64 = int.shl.checked(high,r2)
  high3:u64 = int.shl.checked(high,r3)
  high4:u64 = int.shl.checked(high,r4)
  y0:u64 = bit.xor(lo,high)
  y1:u64 = bit.xor(high2,high3)
  y2:u64 = bit.xor(y0,y1)
  out:u64 = bit.xor(y2,high4)
  ret(out)
end
fn gf_mul_spread(a:u64,b:u64) -> (u64) effects(trap) entry(start)
block start(a:u64,b:u64)
  a1:u64 = call(a) {"function":"gf_spread"}
  b1:u64 = call(b) {"function":"gf_spread"}
  p:u64 = int.mul.wrap(a1,b1)
  lane:u64 = const() {"value":76861433640456465}
  m2:u64 = const() {"value":217020518514230019}
  m3:u64 = const() {"value":4222189076152335}
  m4:u64 = const() {"value":1095216660735}
  m5:u64 = const() {"value":65535}
  s3:u64 = const() {"value":3}
  s6:u64 = const() {"value":6}
  s12:u64 = const() {"value":12}
  s24:u64 = const() {"value":24}
  v1:u64 = bit.and(p,lane)
  t2:u64 = int.shr.checked(v1,s3)
  o2:u64 = bit.or(v1,t2)
  v2:u64 = bit.and(o2,m2)
  t3:u64 = int.shr.checked(v2,s6)
  o3:u64 = bit.or(v2,t3)
  v3:u64 = bit.and(o3,m3)
  t4:u64 = int.shr.checked(v3,s12)
  o4:u64 = bit.or(v3,t4)
  v4:u64 = bit.and(o4,m4)
  t5:u64 = int.shr.checked(v4,s24)
  o5:u64 = bit.or(v4,t5)
  v5:u64 = bit.and(o5,m5)
  result:u64 = call(v5) {"function":"gf_reduce15"}
  ret(result)
end
fn gf_square_spread(a:u64) -> (u64) effects(trap) entry(start)
block start(a:u64)
  c4:u64 = const() {"value":4}
  c2:u64 = const() {"value":2}
  c1:u64 = const() {"value":1}
  m1:u64 = const() {"value":3855}
  m2:u64 = const() {"value":13107}
  m3:u64 = const() {"value":21845}
  x1:u64 = int.shl.checked(a,c4)
  o1:u64 = bit.or(a,x1)
  v1:u64 = bit.and(o1,m1)
  x2:u64 = int.shl.checked(v1,c2)
  o2:u64 = bit.or(v1,x2)
  v2:u64 = bit.and(o2,m2)
  x3:u64 = int.shl.checked(v2,c1)
  o3:u64 = bit.or(v2,x3)
  v3:u64 = bit.and(o3,m3)
  result:u64 = call(v3) {"function":"gf_reduce15"}
  ret(result)
end
fn gf_power_spread(a:u64,b:u64) -> (u64) effects(trap) entry(start)
block start(a:u64,b:u64)
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  empty:bool = compare.eq(b,zero)
  branch empty done(one) loop(a,b,one)
block loop(l_a:u64,l_b:u64,l_v:u64)
  l_one:u64 = const() {"value":1}
  l_zero:u64 = const() {"value":0}
  l_bit:u64 = bit.and(l_b,l_one)
  l_hit:bool = compare.ne(l_bit,l_zero)
  l_next:u64 = int.shr.checked(l_b,l_one)
  branch l_hit multiply(l_a,l_next,l_v) next(l_a,l_next,l_v)
block multiply(m_a:u64,m_b:u64,m_v:u64)
  m_val:u64 = call(m_a,m_v) {"function":"gf_mul_spread"}
  jump next(m_a,m_b,m_val)
block next(n_a:u64,n_b:u64,n_v:u64)
  n_zero:u64 = const() {"value":0}
  n_more:bool = compare.ne(n_b,n_zero)
  branch n_more square(n_a,n_b,n_v) done(n_v)
block square(s_a:u64,s_b:u64,s_v:u64)
  s_next:u64 = call(s_a) {"function":"gf_square_spread"}
  jump loop(s_next,s_b,s_v)
block done(d_v:u64)
  ret(d_v)
end
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_gf_mktables_supplied_compact_v1.hepta').read_text();assert sha(s.encode())=='e11eb92d8d496f1f7d745410f69309cf68caa9f9a32b72f13b103503d714d3f3';n=s.index('fn native_linux_gf_table_row_supplied_v1(');prefix=s[:n];assert prefix.count('"function":"mul"')==prefix.count('"function":"power"')==1;prefix=prefix.replace('"function":"mul"','"function":"gf_mul_spread"').replace('"function":"power"','"function":"gf_power_spread"');out=prefix+s[n:]+NEW;path=R/'src/linux_gf_scalar_spread_v1.hepta'
 if a.check:assert path.read_text()==out
 else:path.write_text(out)
 print(sha(out.encode()))
if __name__=='__main__':main()
