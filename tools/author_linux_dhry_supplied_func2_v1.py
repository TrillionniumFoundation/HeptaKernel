#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite original Dhrystone benchmark supplied fixed byte pairs, explicit prior scalars."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_dhry_supplied_func2_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_dhry_func2_supplied_v1)
import native_linux_strcmp_v1(readbuf,readbuf) -> (u64) effects(read,trap)
fn native_linux_dhry_func2_supplied_v1(a:readbuf,b:readbuf,prior:i64,ch:u64) -> (u64) effects(read,trap) entry(start)
block start(a:readbuf,b:readbuf,prior:i64,ch:u64)
  thirtyone:usize = const() {"value":31}
  cap:u64 = const() {"value":255}
  minraw:u64 = const() {"value":18446744071562067968}
  min:i64 = int.cast(minraw) {"mode":"wrap"}
  max:i64 = const() {"value":2147483647}
  al:usize = buffer.len(a)
  bl:usize = buffer.len(b)
  aok:bool = compare.eq(al,thirtyone)
  bok:bool = compare.eq(bl,thirtyone)
  lo:bool = compare.ge(prior,min)
  hi:bool = compare.le(prior,max)
  pok:bool = bool.and(lo,hi)
  cok:bool = compare.le(ch,cap)
  pair:bool = bool.and(aok,bok)
  fields:bool = bool.and(pok,cok)
  ok:bool = bool.and(pair,fields)
  branch ok finite(a,b,prior,ch) invalid()
block finite(f_a:readbuf,f_b:readbuf,f_prior:i64,f_ch:u64)
  two:usize = const() {"value":2}
  three:usize = const() {"value":3}
  left:u8 = buffer.load(f_a,two)
  right:u8 = buffer.load(f_b,three)
  differs:bool = compare.ne(left,right)
  branch differs compare(f_a,f_b,f_prior,f_ch) invalid()
block compare(c_a:readbuf,c_b:readbuf,c_prior:i64,c_ch:u64)
  actual:u64 = call(c_a,c_b) {"function":"native_linux_strcmp_v1"}
  bad:u64 = const() {"value":9223372036854775808}
  valid:bool = compare.ne(actual,bad)
  branch valid result(actual,c_prior,c_ch) invalid()
block result(r_actual:u64,r_prior:i64,r_ch:u64)
  prior32:u32 = int.cast(r_prior) {"mode":"wrap"}
  prior64:u64 = int.cast(prior32) {"mode":"wrap"}
  ten:u64 = const() {"value":10}
  zero:i64 = const() {"value":0}
  one:u64 = const() {"value":1}
  z:u64 = const() {"value":0}
  eight:u64 = const() {"value":8}
  forty:u64 = const() {"value":40}
  cmp:i64 = int.cast(r_actual) {"mode":"wrap"}
  greater:bool = compare.gt(cmp,zero)
  intglob:u64 = select(greater,ten,prior64)
  result:u64 = select(greater,one,z)
  globbits:u64 = int.shl.checked(intglob,eight)
  chbits:u64 = int.shl.checked(r_ch,forty)
  together:u64 = bit.or(globbits,chbits)
  out:u64 = bit.or(together,result)
  ret(out)
block invalid()
  error:u64 = const() {"value":9223372036854775808}
  ret(error)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
