#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded anonymous copied prefix count, no compression state or actual list/pointer."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_lz4_count_supplied_values_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_lz4_count_supplied_values_v1)
import native_linux_lz4_common_bytes_supplied_v1(u64,u64,u64) -> (u64) effects(trap)
fn native_linux_lz4_count_supplied_values_v1(a:readbuf,b:readbuf,n:u64,profile:u64) -> (u64) effects(read,trap) entry(start)
block start(a:readbuf,b:readbuf,n:u64,profile:u64)
  three:u64 = const() {"value":3}
  one:u64 = const() {"value":1}
  cap:u64 = const() {"value":4096}
  al0:usize = buffer.len(a)
  bl0:usize = buffer.len(b)
  al:u64 = int.cast(al0) {"mode":"wrap"}
  bl:u64 = int.cast(bl0) {"mode":"wrap"}
  av:bool = compare.ge(al,n)
  bv:bool = compare.ge(bl,n)
  length:bool = compare.le(n,cap)
  p_ok:bool = compare.le(profile,three)
  pair:bool = bool.and(av,bv)
  domain:bool = bool.and(length,p_ok)
  ok:bool = bool.and(pair,domain)
  two:u64 = const() {"value":2}
  eight:u64 = const() {"value":8}
  four:u64 = const() {"value":4}
  zero:u64 = const() {"value":0}
  is64:bool = compare.lt(profile,two)
  step:u64 = select(is64,eight,four)
  order:u64 = bit.and(profile,one)
  branch ok loop(a,b,n,zero,step,order) invalid()
block loop(l_a:readbuf,l_b:readbuf,l_n:u64,l_i:u64,l_step:u64,l_order:u64)
  remain:u64 = int.sub.wrap(l_n,l_i)
  whole:bool = compare.ge(remain,l_step)
  branch whole words(l_a,l_b,l_n,l_i,l_step,l_order) tail(l_a,l_b,l_n,l_i)
block words(w_a:readbuf,w_b:readbuf,w_n:u64,w_i:u64,w_step:u64,w_order:u64)
  va:u64 = call(w_a,w_i,w_step,w_order) {"function":"load_word"}
  vb:u64 = call(w_b,w_i,w_step,w_order) {"function":"load_word"}
  diff:u64 = bit.xor(va,vb)
  zero2:u64 = const() {"value":0}
  equal:bool = compare.eq(diff,zero2)
  next:u64 = int.add.wrap(w_i,w_step)
  branch equal loop(w_a,w_b,w_n,next,w_step,w_order) partial(diff,w_step,w_order,w_i)
block partial(p_diff:u64,p_step:u64,p_order:u64,p_i:u64)
  eight2:u64 = const() {"value":8}
  width:u64 = int.mul.wrap(p_step,eight2)
  prefix:u64 = call(p_diff,width,p_order) {"function":"native_linux_lz4_common_bytes_supplied_v1"}
  out:u64 = int.add.wrap(p_i,prefix)
  ret(out)
block tail(t_a:readbuf,t_b:readbuf,t_n:u64,t_i:u64)
  more:bool = compare.lt(t_i,t_n)
  branch more byte(t_a,t_b,t_n,t_i) finish(t_i)
block byte(x_a:readbuf,x_b:readbuf,x_n:u64,x_i:u64)
  one2:u64 = const() {"value":1}
  index:usize = int.cast(x_i) {"mode":"wrap"}
  av8:u8 = buffer.load(x_a,index)
  bv8:u8 = buffer.load(x_b,index)
  same:bool = compare.eq(av8,bv8)
  nxt:u64 = int.add.wrap(x_i,one2)
  branch same tail(x_a,x_b,x_n,nxt) finish(x_i)
block finish(value:u64)
  ret(value)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn load_word(input:readbuf,base:u64,n:u64,order:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,base:u64,n:u64,order:u64)
  zero:u64 = const() {"value":0}
  jump loop(input,base,n,order,zero,zero)
block loop(l_input:readbuf,l_base:u64,l_n:u64,l_order:u64,l_i:u64,l_acc:u64)
  more:bool = compare.lt(l_i,l_n)
  branch more byte(l_input,l_base,l_n,l_order,l_i,l_acc) finish(l_acc)
block byte(b_input:readbuf,b_base:u64,b_n:u64,b_order:u64,b_i:u64,b_acc:u64)
  one:u64 = const() {"value":1}
  eight:u64 = const() {"value":8}
  rawidx:u64 = int.add.wrap(b_base,b_i)
  idx:usize = int.cast(rawidx) {"mode":"wrap"}
  val8:u8 = buffer.load(b_input,idx)
  val:u64 = int.cast(val8) {"mode":"wrap"}
  last:u64 = int.sub.wrap(b_n,one)
  rev:u64 = int.sub.wrap(last,b_i)
  be:bool = compare.eq(b_order,one)
  offset:u64 = select(be,rev,b_i)
  shift:u64 = int.mul.wrap(offset,eight)
  part:u64 = int.shl.checked(val,shift)
  acc:u64 = bit.or(b_acc,part)
  next:u64 = int.add.wrap(b_i,one)
  jump loop(b_input,b_base,b_n,b_order,next,acc)
block finish(v:u64)
  ret(v)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
