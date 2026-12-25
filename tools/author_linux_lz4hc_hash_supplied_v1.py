#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Only original LZ4HC hash arithmetic on anonymous supplied four-byte words."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_lz4hc_hash_supplied_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_lz4hc_hash_supplied_v1)
fn native_linux_lz4hc_hash_supplied_v1(input:readbuf,profile:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,profile:u64)
  one:u64 = const() {"value":1}
  four:u64 = const() {"value":4}
  cap:u64 = const() {"value":4096}
  len0:usize = buffer.len(input)
  len:u64 = int.cast(len0) {"mode":"wrap"}
  p_ok:bool = compare.le(profile,one)
  enough:bool = compare.ge(len,four)
  capped:bool = compare.le(len,cap)
  ready:bool = bool.and(enough,capped)
  ok:bool = bool.and(p_ok,ready)
  branch ok read(input,profile,four) invalid()
block read(r_input:readbuf,r_order:u64,r_need:u64)
  zero:u64 = const() {"value":0}
  jump loop(r_input,r_order,r_need,zero,zero)
block loop(l_input:readbuf,l_order:u64,l_need:u64,l_i:u64,l_acc:u64)
  more:bool = compare.lt(l_i,l_need)
  branch more take(l_input,l_order,l_need,l_i,l_acc) choose(l_acc)
block take(t_input:readbuf,t_order:u64,t_need:u64,t_i:u64,t_acc:u64)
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
  jump loop(t_input,t_order,t_need,next,acc)
block choose(c_acc:u64)
  h_val:u32 = int.cast(c_acc) {"mode":"wrap"}
  prime:u32 = const() {"value":2654435761}
  h_shift:u32 = const() {"value":17}
  product:u32 = int.mul.wrap(h_val,prime)
  hash:u32 = int.shr.checked(product,h_shift)
  result:u64 = int.cast(hash) {"mode":"wrap"}
  ret(result)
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
