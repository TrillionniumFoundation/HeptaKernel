#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary generic CRC32 LE/BE/C supplied bytes, typed preexisting byte providers."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_crc32_supplied_values_v1.hepta'
def generate():
 out=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports(native_linux_crc32_le_supplied_values_v1,native_linux_crc32_be_supplied_values_v1,native_linux_crc32c_supplied_values_v1)']
 pairs=[('crc32_le','native_linux_blk_crc32_le_byte_scalar_v1'),('crc32_be','native_linux_crc32_be_byte_value_v1'),('crc32c','native_linux_crc32c_byte_value_v1')]
 for _,n in pairs:out.append(f'import {n}(u32,u8) -> (u32) effects(trap)')
 for name,provider in pairs:
  out.extend([f'fn native_linux_{name}_supplied_values_v1(input:readbuf,seed:u64) -> (u64) effects(read,trap) entry(start)','block start(input:readbuf,seed:u64)','  cap:usize = const() {"value":16384}','  max:u64 = const() {"value":4294967295}','  len:usize = buffer.len(input)','  lok:bool = compare.le(len,cap)','  sok:bool = compare.le(seed,max)','  ok:bool = bool.and(lok,sok)','  idx:usize = const() {"value":0}','  seed32:u32 = int.cast(seed) {"mode":"wrap"}','  branch ok loop(input,len,idx,seed32) invalid()','block loop(l_input:readbuf,l_len:usize,l_idx:usize,l_crc:u32)','  more:bool = compare.lt(l_idx,l_len)','  branch more step(l_input,l_len,l_idx,l_crc) done(l_crc)','block step(s_input:readbuf,s_len:usize,s_idx:usize,s_crc:u32)','  one:usize = const() {"value":1}','  b:u8 = buffer.load(s_input,s_idx)',f'  val:u32 = call(s_crc,b) {{"function":"{provider}"}}','  next:usize = int.add.wrap(s_idx,one)','  jump loop(s_input,s_len,next,val)','block done(d_crc:u32)','  out:u64 = int.cast(d_crc) {"mode":"wrap"}','  ret(out)','block invalid()','  bad:u64 = const() {"value":9223372036854775808}','  ret(bad)','end'])
 return ('\n'.join(out)+'\n').encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=generate()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
