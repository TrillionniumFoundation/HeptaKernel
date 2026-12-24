#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generic T10 polynomial numerical checksum on anonymous supplied immutable bytes."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_crc_t10dif_supplied_values_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_crc_t10dif_supplied_values_v1)
fn native_linux_crc_t10dif_supplied_values_v1(input:readbuf,seed:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,seed:u64)
  cap:usize = const() {"value":16384}
  max:u64 = const() {"value":65535}
  len:usize = buffer.len(input)
  lok:bool = compare.le(len,cap)
  sok:bool = compare.le(seed,max)
  ok:bool = bool.and(lok,sok)
  z:usize = const() {"value":0}
  branch ok loop(input,len,z,seed) invalid()
block loop(l_input:readbuf,l_len:usize,l_i:usize,l_crc:u64)
  more:bool = compare.lt(l_i,l_len)
  branch more step(l_input,l_len,l_i,l_crc) done(l_crc)
block step(s_input:readbuf,s_len:usize,s_i:usize,s_crc:u64)
  one:usize = const() {"value":1}
  eight:u64 = const() {"value":8}
  b:u8 = buffer.load(s_input,s_i)
  u:u64 = int.cast(b) {"mode":"wrap"}
  high:u64 = int.shl.checked(u,eight)
  mix:u64 = bit.xor(s_crc,high)
  out:u64 = call(mix) {"function":"round_byte"}
  next:usize = int.add.wrap(s_i,one)
  jump loop(s_input,s_len,next,out)
block done(d_crc:u64)
  ret(d_crc)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn round_byte(v:u64) -> (u64) effects(trap) entry(start)
block start(v:u64)
  eight:u64 = const() {"value":8}
  jump loop(v,eight)
block loop(l_v:u64,l_n:u64)
  zero:u64 = const() {"value":0}
  done:bool = compare.eq(l_n,zero)
  branch done finish(l_v) bit(l_v,l_n)
block bit(b_v:u64,b_n:u64)
  top:u64 = const() {"value":32768}
  mask:u64 = const() {"value":65535}
  one:u64 = const() {"value":1}
  z:u64 = const() {"value":0}
  poly:u64 = const() {"value":35767}
  high:u64 = bit.and(b_v,top)
  use:bool = compare.ne(high,z)
  p:u64 = select(use,poly,z)
  shift:u64 = int.shl.checked(b_v,one)
  trim:u64 = bit.and(shift,mask)
  new:u64 = bit.xor(trim,p)
  remain:u64 = int.sub.wrap(b_n,one)
  jump loop(new,remain)
block finish(out:u64)
  ret(out)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
