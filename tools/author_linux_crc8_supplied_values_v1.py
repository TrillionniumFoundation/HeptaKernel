#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary anonymous CRC8 table projection and copied bytes, not security or actual packets."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_crc8_supplied_values_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_crc8_populate_msb_supplied_v1,native_linux_crc8_populate_lsb_supplied_v1,native_linux_crc8_supplied_values_v1)
fn native_linux_crc8_populate_msb_supplied_v1(output:mutbuf,poly:u64) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,poly:u64)
  mode:u64 = const() {"value":0}
  out:u64 = call(output,poly,mode) {"function":"populate"}
  ret(out)
end
fn native_linux_crc8_populate_lsb_supplied_v1(output:mutbuf,poly:u64) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,poly:u64)
  mode:u64 = const() {"value":1}
  out:u64 = call(output,poly,mode) {"function":"populate"}
  ret(out)
end
fn populate(output:mutbuf,poly:u64,mode:u64) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,poly:u64,mode:u64)
  extent:u64 = const() {"value":256}
  cap:u64 = const() {"value":255}
  z:u64 = const() {"value":0}
  len0:usize = buffer.len(output)
  len:u64 = int.cast(len0) {"mode":"wrap"}
  lok:bool = compare.eq(len,extent)
  pok:bool = compare.le(poly,cap)
  ok:bool = bool.and(lok,pok)
  branch ok loop(output,poly,mode,z) invalid()
block loop(l_out:mutbuf,l_poly:u64,l_mode:u64,l_i:u64)
  end:u64 = const() {"value":256}
  more:bool = compare.lt(l_i,end)
  branch more write(l_out,l_poly,l_mode,l_i) done()
block write(w_out:mutbuf,w_poly:u64,w_mode:u64,w_i:u64)
  crc:u64 = call(w_i,w_poly,w_mode) {"function":"entry_value"}
  b:u8 = int.cast(crc) {"mode":"wrap"}
  index:usize = int.cast(w_i) {"mode":"wrap"}
  _ = buffer.store(w_out,index,b)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(w_i,one)
  jump loop(w_out,w_poly,w_mode,next)
block done()
  zero:u64 = const() {"value":0}
  ret(zero)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn entry_value(value:u64,poly:u64,mode:u64) -> (u64) effects(trap) entry(start)
block start(value:u64,poly:u64,mode:u64)
  z:u64 = const() {"value":0}
  jump bits(value,poly,mode,z)
block bits(b_v:u64,b_poly:u64,b_mode:u64,b_i:u64)
  eight:u64 = const() {"value":8}
  more:bool = compare.lt(b_i,eight)
  branch more apply(b_v,b_poly,b_mode,b_i) done(b_v)
block apply(a_v:u64,a_poly:u64,a_mode:u64,a_i:u64)
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  top:u64 = const() {"value":128}
  mask:u64 = const() {"value":255}
  lsb:u64 = bit.and(a_v,one)
  msb:u64 = bit.and(a_v,top)
  is_lsb:bool = compare.eq(a_mode,one)
  bit:u64 = select(is_lsb,lsb,msb)
  use_poly:bool = compare.ne(bit,zero)
  chosen_poly:u64 = select(use_poly,a_poly,zero)
  left0:u64 = int.shl.checked(a_v,one)
  left:u64 = bit.and(left0,mask)
  right:u64 = int.shr.checked(a_v,one)
  shift:u64 = select(is_lsb,right,left)
  new:u64 = bit.xor(shift,chosen_poly)
  next:u64 = int.add.wrap(a_i,one)
  jump bits(new,a_poly,a_mode,next)
block done(out:u64)
  ret(out)
end
fn native_linux_crc8_supplied_values_v1(table:readbuf,input:readbuf,crc:u64) -> (u64) effects(read,trap) entry(start)
block start(table:readbuf,input:readbuf,crc:u64)
  extent:usize = const() {"value":256}
  cap:usize = const() {"value":4096}
  max:u64 = const() {"value":255}
  tl:usize = buffer.len(table)
  il:usize = buffer.len(input)
  t_ok:bool = compare.eq(tl,extent)
  i_ok:bool = compare.le(il,cap)
  c_ok:bool = compare.le(crc,max)
  ti:bool = bool.and(t_ok,i_ok)
  ok:bool = bool.and(ti,c_ok)
  z:usize = const() {"value":0}
  branch ok loop(table,input,il,z,crc) invalid()
block loop(l_table:readbuf,l_input:readbuf,l_len:usize,l_idx:usize,l_crc:u64)
  more:bool = compare.lt(l_idx,l_len)
  branch more step(l_table,l_input,l_len,l_idx,l_crc) done(l_crc)
block step(s_table:readbuf,s_input:readbuf,s_len:usize,s_idx:usize,s_crc:u64)
  one:usize = const() {"value":1}
  b:u8 = buffer.load(s_input,s_idx)
  u:u64 = int.cast(b) {"mode":"wrap"}
  index0:u64 = bit.xor(s_crc,u)
  index:usize = int.cast(index0) {"mode":"wrap"}
  c:u8 = buffer.load(s_table,index)
  cv:u64 = int.cast(c) {"mode":"wrap"}
  next:usize = int.add.wrap(s_idx,one)
  jump loop(s_table,s_input,s_len,next,cv)
block done(out:u64)
  ret(out)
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
