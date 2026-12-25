#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite fixed ordinary Dhrystone loop control, caller-owned values, no kernel timing."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_dhry_fixed_loop_control_v1.hepta'
def generate():
 p=(R/'src/linux_dhry_supplied_proc8_v1.hepta').read_bytes();assert hashlib.sha256(p).hexdigest()=='fe63baaab7aecceb979984a5dd7cff24557137d906217cfcf3b1b8de2b55f3b1';helper=p[p.index(b'fn read32('):].decode()
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_dhry_fixed_loop_control_v1)
import native_linux_dhry_proc2_supplied_v1(i64,i64,u64) -> (u64) effects(trap)
import native_linux_dhry_proc4_supplied_v1(u64,u64) -> (u64) effects(trap)
import native_linux_dhry_proc5_supplied_v1() -> (u64) effects(trap)
import native_linux_dhry_proc7_supplied_v1(i64,i64) -> (u64) effects(trap)
import native_linux_dhry_proc8_supplied_v1(mutbuf,i64,i64) -> (u64) effects(read,write,trap)
import native_linux_dhry_func1_supplied_v1(u64,u64,u64) -> (u64) effects(trap)
import native_linux_dhry_proc1_supplied_two_records_v1(mutbuf,i64) -> (u64) effects(read,write,trap)
fn native_linux_dhry_fixed_loop_control_v1(arrays:mutbuf,records:mutbuf,meta:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(arrays:mutbuf,records:mutbuf,meta:mutbuf)
  asize:usize = const() {"value":10200}
  rsize:usize = const() {"value":94}
  msize:usize = const() {"value":36}
  an:usize = buffer.len(arrays)
  rn:usize = buffer.len(records)
  mn:usize = buffer.len(meta)
  aok:bool = compare.eq(an,asize)
  rok:bool = compare.eq(rn,rsize)
  mok:bool = compare.eq(mn,msize)
  ar:bool = bool.and(aok,rok)
  valid:bool = bool.and(ar,mok)
  branch valid count(arrays,records,meta) invalid()
block count(c_arrays:mutbuf,c_records:mutbuf,c_meta:mutbuf)
  zero:usize = const() {"value":0}
  one32:u32 = const() {"value":1}
  cap:u32 = const() {"value":1024}
  read:readbuf = borrow.read(c_meta)
  n32:u32 = call(read,zero) {"function":"read32"}
  _ = loan.end(read)
  lo:bool = compare.ge(n32,one32)
  hi:bool = compare.le(n32,cap)
  n_ok:bool = bool.and(lo,hi)
  n:u64 = int.cast(n32) {"mode":"wrap"}
  branch n_ok validate(c_arrays,c_records,c_meta,n) invalid()
block validate(v_arrays:mutbuf,v_records:mutbuf,v_meta:mutbuf,v_n:u64)
  o0:usize = const() {"value":0}
  o4:usize = const() {"value":4}
  o8:usize = const() {"value":8}
  o47:usize = const() {"value":47}
  o51:usize = const() {"value":51}
  o55:usize = const() {"value":55}
  oa:usize = const() {"value":1828}
  r:readbuf = borrow.read(v_records)
  ap:u32 = call(r,o0) {"function":"read32"}
  ad:u32 = call(r,o4) {"function":"read32"}
  ae:u32 = call(r,o8) {"function":"read32"}
  bp:u32 = call(r,o47) {"function":"read32"}
  bd:u32 = call(r,o51) {"function":"read32"}
  be:u32 = call(r,o55) {"function":"read32"}
  _ = loan.end(r)
  one:u32 = const() {"value":1}
  two:u32 = const() {"value":2}
  z:u32 = const() {"value":0}
  four:u32 = const() {"value":4}
  av:bool = compare.eq(ap,one)
  adv:bool = compare.eq(ad,z)
  aev:bool = compare.eq(ae,two)
  bv:bool = compare.le(bp,one)
  bdv:bool = compare.eq(bd,z)
  bev:bool = compare.le(be,four)
  aa:bool = bool.and(av,adv)
  aaa:bool = bool.and(aa,aev)
  bb:bool = bool.and(bv,bdv)
  bbb:bool = bool.and(bb,bev)
  record_ok:bool = bool.and(aaa,bbb)
  ar_view:readbuf = borrow.read(v_arrays)
  cell:u32 = call(ar_view,oa) {"function":"read32"}
  _ = loan.end(ar_view)
  signed:i32 = int.cast(cell) {"mode":"wrap"}
  wide:i64 = int.cast(signed) {"mode":"wrap"}
  signed_n:i64 = int.cast(v_n) {"mode":"wrap"}
  last:i64 = int.add.wrap(wide,signed_n)
  max:i64 = const() {"value":2147483647}
  strict:bool = compare.le(last,max)
  ok:bool = bool.and(record_ok,strict)
  initial:u64 = const() {"value":0}
  branch ok loop(v_arrays,v_records,v_meta,v_n,initial) invalid()
block loop(l_arrays:mutbuf,l_records:mutbuf,l_meta:mutbuf,l_n:u64,l_i:u64)
  more:bool = compare.lt(l_i,l_n)
  branch more scalars(l_arrays,l_records,l_meta,l_n,l_i) done(l_meta)
block scalars(s_arrays:mutbuf,s_records:mutbuf,s_meta:mutbuf,s_n:u64,s_i:u64)
  expected5:u64 = const() {"value":279172874240}
  expected4:u64 = const() {"value":283467841537}
  expected7:u64 = const() {"value":7}
  a:u64 = const() {"value":65}
  b:u64 = const() {"value":66}
  c:u64 = const() {"value":67}
  twoi:i64 = const() {"value":2}
  threei:i64 = const() {"value":3}
  sh:u64 = const() {"value":32}
  proc5:u64 = call() {"function":"native_linux_dhry_proc5_supplied_v1"}
  ch:u64 = int.shr.checked(proc5,sh)
  boolraw:u32 = int.cast(proc5) {"mode":"wrap"}
  boolprior:u64 = int.cast(boolraw) {"mode":"wrap"}
  proc4:u64 = call(ch,boolprior) {"function":"native_linux_dhry_proc4_supplied_v1"}
  p7:u64 = call(twoi,threei) {"function":"native_linux_dhry_proc7_supplied_v1"}
  f1:u64 = call(a,c,ch) {"function":"native_linux_dhry_func1_supplied_v1"}
  f2:u64 = call(b,c,ch) {"function":"native_linux_dhry_func1_supplied_v1"}
  chbits:u64 = int.shl.checked(a,sh)
  p5ok:bool = compare.eq(proc5,expected5)
  p4ok:bool = compare.eq(proc4,expected4)
  p7ok:bool = compare.eq(p7,expected7)
  f1ok:bool = compare.eq(f1,chbits)
  f2ok:bool = compare.eq(f2,chbits)
  ca:bool = bool.and(p5ok,p4ok)
  cb:bool = bool.and(p7ok,f1ok)
  cd:bool = bool.and(cb,f2ok)
  preok:bool = bool.and(ca,cd)
  branch preok control(s_arrays,s_records,s_meta,s_n,s_i,p7) invalid()
block control(k_arrays:mutbuf,k_records:mutbuf,k_meta:mutbuf,k_n:u64,k_i:u64,k_seven:u64)
  three:i64 = const() {"value":3}
  five:u64 = const() {"value":5}
  kval:i64 = int.cast(k_seven) {"mode":"wrap"}
  globu:u64 = call(k_arrays,three,kval) {"function":"native_linux_dhry_proc8_supplied_v1"}
  g_ok:bool = compare.eq(globu,five)
  branch g_ok records_update(k_arrays,k_records,k_meta,k_n,k_i,globu,k_seven) invalid()
block records_update(u_arrays:mutbuf,u_records:mutbuf,u_meta:mutbuf,u_n:u64,u_i:u64,u_glob:u64,u_seven:u64)
  glob:i64 = int.cast(u_glob) {"mode":"wrap"}
  zero3:u64 = const() {"value":0}
  one3:u64 = const() {"value":1}
  u_a:u64 = const() {"value":65}
  u_three:i64 = const() {"value":3}
  u_7:i64 = int.cast(u_seven) {"mode":"wrap"}
  rstatus:u64 = call(u_records,glob) {"function":"native_linux_dhry_proc1_supplied_two_records_v1"}
  good:bool = compare.eq(rstatus,zero3)
  product:i64 = int.mul.wrap(u_three,u_three)
  int1:i64 = int.div.checked(product,u_7)
  delta:i64 = int.sub.wrap(product,u_7)
  seven_const:i64 = const() {"value":7}
  mul:i64 = int.mul.wrap(seven_const,delta)
  int2:i64 = int.sub.wrap(mul,int1)
  final1:u64 = call(int1,glob,u_a) {"function":"native_linux_dhry_proc2_supplied_v1"}
  expectedfin:u64 = const() {"value":5}
  thirteen:i64 = const() {"value":13}
  f_ok:bool = compare.eq(final1,expectedfin)
  i2ok:bool = compare.eq(int2,thirteen)
  all_a:bool = bool.and(good,f_ok)
  all:bool = bool.and(all_a,i2ok)
  next:u64 = int.add.wrap(u_i,one3)
  branch all loop(u_arrays,u_records,u_meta,u_n,next) invalid()
block done(d_meta:mutbuf)
  d4:usize = const() {"value":4}
  d8:usize = const() {"value":8}
  d12:usize = const() {"value":12}
  d16:usize = const() {"value":16}
  d20:usize = const() {"value":20}
  d24:usize = const() {"value":24}
  d28:usize = const() {"value":28}
  d32:usize = const() {"value":32}
  d5:u32 = const() {"value":5}
  d1:u32 = const() {"value":1}
  d65:u32 = const() {"value":65}
  d66:u32 = const() {"value":66}
  d13:u32 = const() {"value":13}
  d7:u32 = const() {"value":7}
  _ = call(d_meta,d4,d5) {"function":"store32"}
  _ = call(d_meta,d8,d1) {"function":"store32"}
  _ = call(d_meta,d12,d65) {"function":"store32"}
  _ = call(d_meta,d16,d66) {"function":"store32"}
  _ = call(d_meta,d20,d5) {"function":"store32"}
  _ = call(d_meta,d24,d13) {"function":"store32"}
  _ = call(d_meta,d28,d7) {"function":"store32"}
  _ = call(d_meta,d32,d1) {"function":"store32"}
  success:u64 = const() {"value":0}
  ret(success)
block invalid()
  fail:u64 = const() {"value":9223372036854775808}
  ret(fail)
end
'''
 return (s+helper).encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=generate()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
