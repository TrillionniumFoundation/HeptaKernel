#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied numeric CRC4/CRC7 checksums, explicit domain."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_crc47_supplied_values_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_crc4_supplied_values_v1,native_linux_crc7_be_supplied_values_v1)
fn native_linux_crc4_supplied_values_v1(crc:u64,x:u64,bits:u64) -> (u64) effects(trap) entry(start)
block start(crc:u64,x:u64,bits:u64)
  fifteen:u64 = const() {"value":15}
  sixty3:u64 = const() {"value":63}
  c_ok:bool = compare.le(crc,fifteen)
  bits_ok:bool = compare.le(bits,sixty3)
  ok:bool = bool.and(c_ok,bits_ok)
  branch ok setup(crc,x,bits) invalid()
block setup(s_crc:u64,s_x:u64,s_bits:u64)
  one:u64 = const() {"value":1}
  three:u64 = const() {"value":3}
  alignmask:u64 = const() {"value":18446744073709551612}
  top:u64 = int.shl.checked(one,s_bits)
  mask:u64 = int.sub.wrap(top,one)
  masked:u64 = bit.and(s_x,mask)
  up:u64 = int.add.wrap(s_bits,three)
  aligned:u64 = bit.and(up,alignmask)
  jump loop(s_crc,masked,aligned)
block loop(l_crc:u64,l_x:u64,l_left:u64)
  four:u64 = const() {"value":4}
  more:bool = compare.ge(l_left,four)
  branch more nibble(l_crc,l_x,l_left) done(l_crc)
block nibble(n_crc:u64,n_x:u64,n_left:u64)
  n4:u64 = const() {"value":4}
  n15:u64 = const() {"value":15}
  table:u64 = const() {"value":3808514082303876720}
  next:u64 = int.sub.wrap(n_left,n4)
  shifted:u64 = int.shr.checked(n_x,next)
  word:u64 = bit.and(shifted,n15)
  index:u64 = bit.xor(n_crc,word)
  offset:u64 = int.mul.wrap(index,n4)
  lookup:u64 = int.shr.checked(table,offset)
  out:u64 = bit.and(lookup,n15)
  jump loop(out,n_x,next)
block done(d_crc:u64)
  ret(d_crc)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn native_linux_crc7_be_supplied_values_v1(input:readbuf,crc:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,crc:u64)
  cap:usize = const() {"value":16384}
  max:u64 = const() {"value":255}
  len:usize = buffer.len(input)
  lok:bool = compare.le(len,cap)
  cok:bool = compare.le(crc,max)
  ok:bool = bool.and(lok,cok)
  z:usize = const() {"value":0}
  branch ok loop(input,len,z,crc) invalid()
block loop(l_input:readbuf,l_len:usize,l_i:usize,l_crc:u64)
  more:bool = compare.lt(l_i,l_len)
  branch more take(l_input,l_len,l_i,l_crc) done(l_crc)
block take(t_input:readbuf,t_len:usize,t_i:usize,t_crc:u64)
  one:usize = const() {"value":1}
  b:u8 = buffer.load(t_input,t_i)
  u:u64 = int.cast(b) {"mode":"wrap"}
  x:u64 = bit.xor(u,t_crc)
  out:u64 = call(x) {"function":"entry7"}
  next:usize = int.add.wrap(t_i,one)
  jump loop(t_input,t_len,next,out)
block done(d_crc:u64)
  ret(d_crc)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn entry7(v:u64) -> (u64) effects(trap) entry(start)
block start(v:u64)
  z:u64 = const() {"value":0}
  jump loop(v,z)
block loop(l_v:u64,l_i:u64)
  eight:u64 = const() {"value":8}
  more:bool = compare.lt(l_i,eight)
  branch more step(l_v,l_i) done(l_v)
block step(s_v:u64,s_i:u64)
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  top:u64 = const() {"value":128}
  mask:u64 = const() {"value":255}
  poly:u64 = const() {"value":18}
  b:u64 = bit.and(s_v,top)
  use:bool = compare.ne(b,zero)
  p:u64 = select(use,poly,zero)
  shifted:u64 = int.shl.checked(s_v,one)
  trunc:u64 = bit.and(shifted,mask)
  new:u64 = bit.xor(trunc,p)
  next:u64 = int.add.wrap(s_i,one)
  jump loop(new,next)
block done(out:u64)
  ret(out)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
