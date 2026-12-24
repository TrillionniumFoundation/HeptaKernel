#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary explicit Dhrystone benchmark scalar projection, no actual kernel state."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_dhry_supplied_scalar_v1.hepta'
P='native_linux_dhry_'
S='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_dhry_func3_supplied_v1,native_linux_dhry_proc6_supplied_v1,native_linux_dhry_proc7_supplied_v1,native_linux_dhry_func1_supplied_v1)\n'+'''
fn native_linux_dhry_func3_supplied_v1(e:u64) -> (u64) effects(trap) entry(start)
block start(e:u64)
  four:u64 = const() {"value":4}
  two:u64 = const() {"value":2}
  bad:u64 = const() {"value":9223372036854775808}
  valid:bool = compare.le(e,four)
  eq:bool = compare.eq(e,two)
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  value:u64 = select(eq,one,zero)
  out:u64 = select(valid,value,bad)
  ret(out)
end
fn native_linux_dhry_proc6_supplied_v1(e:u64,glob:i64) -> (u64) effects(trap) entry(start)
block start(e:u64,glob:i64)
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  three:u64 = const() {"value":3}
  four:u64 = const() {"value":4}
  bad:u64 = const() {"value":9223372036854775808}
  minraw:u64 = const() {"value":18446744071562067968}
  min:i64 = int.cast(minraw) {"mode":"wrap"}
  max:i64 = const() {"value":2147483647}
  hundred:i64 = const() {"value":100}
  lo:bool = compare.ge(glob,min)
  hi:bool = compare.le(glob,max)
  validglob:bool = bool.and(lo,hi)
  valide:bool = compare.le(e,four)
  valid:bool = bool.and(validglob,valide)
  eq0:bool = compare.eq(e,zero)
  eq1:bool = compare.eq(e,one)
  eq2:bool = compare.eq(e,two)
  eq4:bool = compare.eq(e,four)
  above:bool = compare.gt(glob,hundred)
  case1:u64 = select(above,zero,three)
  base:u64 = select(eq4,two,three)
  a:u64 = select(eq2,one,base)
  b:u64 = select(eq1,case1,a)
  c:u64 = select(eq0,zero,b)
  out:u64 = select(valid,c,bad)
  ret(out)
end
fn native_linux_dhry_proc7_supplied_v1(a:i64,b:i64) -> (u64) effects(trap) entry(start)
block start(a:i64,b:i64)
  minraw:u64 = const() {"value":18446744071562067968}
  min:i64 = int.cast(minraw) {"mode":"wrap"}
  max:i64 = const() {"value":2147483647}
  alo:bool = compare.ge(a,min)
  ahi:bool = compare.le(a,max)
  blo:bool = compare.ge(b,min)
  bhi:bool = compare.le(b,max)
  aok:bool = bool.and(alo,ahi)
  bok:bool = bool.and(blo,bhi)
  ok:bool = bool.and(aok,bok)
  x:u32 = int.cast(a) {"mode":"wrap"}
  y:u32 = int.cast(b) {"mode":"wrap"}
  two:u32 = const() {"value":2}
  z:u32 = int.add.wrap(x,two)
  res:u32 = int.add.wrap(y,z)
  u:u64 = int.cast(res) {"mode":"wrap"}
  bad:u64 = const() {"value":9223372036854775808}
  out:u64 = select(ok,u,bad)
  ret(out)
end
fn native_linux_dhry_func1_supplied_v1(a:u64,b:u64,prior:u64) -> (u64) effects(trap) entry(start)
block start(a:u64,b:u64,prior:u64)
  cap:u64 = const() {"value":255}
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  shift:u64 = const() {"value":32}
  aok:bool = compare.le(a,cap)
  bok:bool = compare.le(b,cap)
  pok:bool = compare.le(prior,cap)
  ab:bool = bool.and(aok,bok)
  ok:bool = bool.and(ab,pok)
  same:bool = compare.eq(a,b)
  e:u64 = select(same,one,zero)
  ch:u64 = select(same,a,prior)
  chhi:u64 = int.shl.checked(ch,shift)
  packed:u64 = bit.or(chhi,e)
  bad:u64 = const() {"value":9223372036854775808}
  out:u64 = select(ok,packed,bad)
  ret(out)
end
'''.lstrip()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
