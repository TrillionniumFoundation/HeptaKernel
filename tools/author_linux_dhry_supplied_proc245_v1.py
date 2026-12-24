#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit finite synthetic Dhrystone benchmark procedure scalar values."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_dhry_supplied_proc245_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_dhry_proc2_supplied_v1,native_linux_dhry_proc4_supplied_v1,native_linux_dhry_proc5_supplied_v1)
fn native_linux_dhry_proc2_supplied_v1(ref:i64,glob:i64,ch:u64) -> (u64) effects(trap) entry(start)
block start(ref:i64,glob:i64,ch:u64)
  minraw:u64 = const() {"value":18446744071562067968}
  min:i64 = int.cast(minraw) {"mode":"wrap"}
  max:i64 = const() {"value":2147483647}
  char_a:u64 = const() {"value":65}
  rlo:bool = compare.ge(ref,min)
  rhi:bool = compare.le(ref,max)
  glo:bool = compare.ge(glob,min)
  ghi:bool = compare.le(glob,max)
  rok:bool = bool.and(rlo,rhi)
  gok:bool = bool.and(glo,ghi)
  pair:bool = bool.and(rok,gok)
  finite:bool = compare.eq(ch,char_a)
  valid:bool = bool.and(pair,finite)
  r:u32 = int.cast(ref) {"mode":"wrap"}
  g:u32 = int.cast(glob) {"mode":"wrap"}
  ten:u32 = const() {"value":10}
  one:u32 = const() {"value":1}
  loc:u32 = int.add.wrap(r,ten)
  minus:u32 = int.sub.wrap(loc,one)
  actual:u32 = int.sub.wrap(minus,g)
  value:u64 = int.cast(actual) {"mode":"wrap"}
  bad:u64 = const() {"value":9223372036854775808}
  out:u64 = select(valid,value,bad)
  ret(out)
end
fn native_linux_dhry_proc4_supplied_v1(ch:u64,prior:u64) -> (u64) effects(trap) entry(start)
block start(ch:u64,prior:u64)
  cap:u64 = const() {"value":255}
  max:u64 = const() {"value":4294967295}
  char_a:u64 = const() {"value":65}
  char_b_bits:u64 = const() {"value":283467841536}
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  cok:bool = compare.le(ch,cap)
  bok:bool = compare.le(prior,max)
  valid:bool = bool.and(cok,bok)
  eq:bool = compare.eq(ch,char_a)
  bit:u64 = select(eq,one,zero)
  bool_value:u64 = bit.or(bit,prior)
  result:u64 = bit.or(bool_value,char_b_bits)
  bad:u64 = const() {"value":9223372036854775808}
  out:u64 = select(valid,result,bad)
  ret(out)
end
fn native_linux_dhry_proc5_supplied_v1() -> (u64) effects(trap) entry(start)
block start()
  char_a_false:u64 = const() {"value":279172874240}
  ret(char_a_false)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
