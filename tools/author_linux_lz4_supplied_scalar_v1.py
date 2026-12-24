#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Only ordinary supplied word hash and common-byte count arithmetic from LZ4."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_lz4_supplied_scalar_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_lz4_hash4_supplied_v1,native_linux_lz4_hash5_supplied_v1,native_linux_lz4_common_bytes_supplied_v1,native_linux_lz4_hash_position_supplied_v1)
fn native_linux_lz4_hash4_supplied_v1(value:u64,table:u64) -> (u64) effects(trap) entry(start)
block start(value:u64,table:u64)
  max:u64 = const() {"value":4294967295}
  two:u64 = const() {"value":2}
  nineteen:u32 = const() {"value":19}
  twenty:u32 = const() {"value":20}
  prime:u32 = const() {"value":2654435761}
  v_ok:bool = compare.le(value,max)
  t_ok:bool = compare.le(table,two)
  ok:bool = bool.and(v_ok,t_ok)
  narrow:u32 = int.cast(value) {"mode":"wrap"}
  prod:u32 = int.mul.wrap(narrow,prime)
  short:bool = compare.eq(table,two)
  shift:u32 = select(short,nineteen,twenty)
  h:u32 = int.shr.checked(prod,shift)
  res:u64 = int.cast(h) {"mode":"wrap"}
  bad:u64 = const() {"value":9223372036854775808}
  out:u64 = select(ok,res,bad)
  ret(out)
end
fn native_linux_lz4_hash5_supplied_v1(value:u64,table:u64,order:u64) -> (u64) effects(trap) entry(start)
block start(value:u64,table:u64,order:u64)
  two:u64 = const() {"value":2}
  one:u64 = const() {"value":1}
  twentyfour:u64 = const() {"value":24}
  fiftyone:u64 = const() {"value":51}
  fiftytwo:u64 = const() {"value":52}
  prime5:u64 = const() {"value":889523592379}
  prime8:u64 = const() {"value":11400714785074694791}
  t_ok:bool = compare.le(table,two)
  o_ok:bool = compare.le(order,one)
  ok:bool = bool.and(t_ok,o_ok)
  big:bool = compare.eq(order,one)
  left:u64 = int.shl.checked(value,twentyfour)
  right:u64 = int.shr.checked(value,twentyfour)
  seq:u64 = select(big,right,left)
  prime:u64 = select(big,prime8,prime5)
  prod:u64 = int.mul.wrap(seq,prime)
  short:bool = compare.eq(table,two)
  shift:u64 = select(short,fiftyone,fiftytwo)
  h:u64 = int.shr.checked(prod,shift)
  bad:u64 = const() {"value":9223372036854775808}
  out:u64 = select(ok,h,bad)
  ret(out)
end
fn native_linux_lz4_common_bytes_supplied_v1(value:u64,width:u64,order:u64) -> (u64) effects(trap) entry(start)
block start(value:u64,width:u64,order:u64)
  w32:u64 = const() {"value":32}
  w64:u64 = const() {"value":64}
  max32:u64 = const() {"value":4294967295}
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  is32:bool = compare.eq(width,w32)
  is64:bool = compare.eq(width,w64)
  fit:bool = compare.le(value,max32)
  good32:bool = bool.and(is32,fit)
  w_ok:bool = bool.or(good32,is64)
  o_ok:bool = compare.le(order,one)
  v_ok:bool = compare.ne(value,zero)
  wo:bool = bool.and(w_ok,o_ok)
  ok:bool = bool.and(wo,v_ok)
  branch ok loop(value,width,order,zero) invalid()
block loop(l_v:u64,l_width:u64,l_order:u64,l_i:u64)
  eight:u64 = const() {"value":8}
  one2:u64 = const() {"value":1}
  zero2:u64 = const() {"value":0}
  mask:u64 = const() {"value":255}
  shift0:u64 = int.mul.wrap(l_i,eight)
  top:u64 = int.sub.wrap(l_width,eight)
  shift1:u64 = int.sub.wrap(top,shift0)
  big:bool = compare.eq(l_order,one2)
  shift:u64 = select(big,shift1,shift0)
  val:u64 = int.shr.checked(l_v,shift)
  byte:u64 = bit.and(val,mask)
  found:bool = compare.ne(byte,zero2)
  next:u64 = int.add.wrap(l_i,one2)
  branch found done(l_i) loop(l_v,l_width,l_order,next)
block done(i:u64)
  ret(i)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn native_linux_lz4_hash_position_supplied_v1(input:readbuf,table:u64,profile:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,table:u64,profile:u64)
  two:u64 = const() {"value":2}
  three:u64 = const() {"value":3}
  one:u64 = const() {"value":1}
  len0:usize = buffer.len(input)
  len:u64 = int.cast(len0) {"mode":"wrap"}
  cap:u64 = const() {"value":4096}
  four:u64 = const() {"value":4}
  eight:u64 = const() {"value":8}
  p_ok:bool = compare.le(profile,three)
  t_ok:bool = compare.le(table,two)
  is64:bool = compare.lt(profile,two)
  is32tab:bool = compare.eq(table,one)
  use8:bool = bool.and(is64,is32tab)
  need:u64 = select(use8,eight,four)
  enough:bool = compare.ge(len,need)
  capped:bool = compare.le(len,cap)
  pt:bool = bool.and(p_ok,t_ok)
  ready:bool = bool.and(enough,capped)
  ok:bool = bool.and(pt,ready)
  endian:u64 = bit.and(profile,one)
  branch ok read(input,table,endian,need) invalid()
block read(r_input:readbuf,r_table:u64,r_order:u64,r_need:u64)
  zero:u64 = const() {"value":0}
  jump loop(r_input,r_table,r_order,r_need,zero,zero)
block loop(l_input:readbuf,l_table:u64,l_order:u64,l_need:u64,l_i:u64,l_acc:u64)
  more:bool = compare.lt(l_i,l_need)
  branch more take(l_input,l_table,l_order,l_need,l_i,l_acc) choose(l_table,l_order,l_need,l_acc)
block take(t_input:readbuf,t_table:u64,t_order:u64,t_need:u64,t_i:u64,t_acc:u64)
  one2:u64 = const() {"value":1}
  eight2:u64 = const() {"value":8}
  idx:usize = int.cast(t_i) {"mode":"wrap"}
  b:u8 = buffer.load(t_input,idx)
  val:u64 = int.cast(b) {"mode":"wrap"}
  last:u64 = int.sub.wrap(t_need,one2)
  reverse:u64 = int.sub.wrap(last,t_i)
  big:bool = compare.eq(t_order,one2)
  selectidx:u64 = select(big,reverse,t_i)
  shift:u64 = int.mul.wrap(selectidx,eight2)
  part:u64 = int.shl.checked(val,shift)
  acc:u64 = bit.or(t_acc,part)
  next:u64 = int.add.wrap(t_i,one2)
  jump loop(t_input,t_table,t_order,t_need,next,acc)
block choose(c_table:u64,c_order:u64,c_need:u64,c_acc:u64)
  eight3:u64 = const() {"value":8}
  use8q:bool = compare.eq(c_need,eight3)
  branch use8q hash5(c_acc,c_table,c_order) hash4(c_acc,c_table)
block hash5(h5_acc:u64,h5_table:u64,h5_order:u64)
  out5:u64 = call(h5_acc,h5_table,h5_order) {"function":"native_linux_lz4_hash5_supplied_v1"}
  ret(out5)
block hash4(h4_acc:u64,h4_table:u64)
  out4:u64 = call(h4_acc,h4_table) {"function":"native_linux_lz4_hash4_supplied_v1"}
  ret(out4)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
