#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary explicit copied-byte CRC16/CCITT/ITU-T numeric checksums."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_crc16_supplied_values_v1.hepta'
def generate():
 z=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports(native_linux_crc16_supplied_values_v1,native_linux_crc_ccitt_supplied_values_v1,native_linux_crc_itu_t_supplied_values_v1)','import native_linux_crc_ccitt_byte_value_v1(u64,u64) -> (u64) effects(trap)','import native_linux_crc_itu_t_byte_value_v1(u64,u64) -> (u64) effects(trap)']
 for i,n in enumerate(['crc16','crc_ccitt','crc_itu_t']):
  z.extend([f'fn native_linux_{n}_supplied_values_v1(input:readbuf,seed:u64) -> (u64) effects(read,trap) entry(start)','block start(input:readbuf,seed:u64)',f'  mode:u64 = const() {{"value":{i}}}','  out:u64 = call(input,seed,mode) {"function":"calculate"}','  ret(out)','end'])
 z.append('''fn calculate(input:readbuf,seed:u64,mode:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,seed:u64,mode:u64)
  cap:usize = const() {"value":16384}
  max:u64 = const() {"value":65535}
  len:usize = buffer.len(input)
  lok:bool = compare.le(len,cap)
  sok:bool = compare.le(seed,max)
  ok:bool = bool.and(lok,sok)
  z:usize = const() {"value":0}
  branch ok loop(input,len,z,seed,mode) invalid()
block loop(l_input:readbuf,l_len:usize,l_i:usize,l_crc:u64,l_mode:u64)
  more:bool = compare.lt(l_i,l_len)
  branch more take(l_input,l_len,l_i,l_crc,l_mode) done(l_crc)
block take(t_input:readbuf,t_len:usize,t_i:usize,t_crc:u64,t_mode:u64)
  one:usize = const() {"value":1}
  zero:u64 = const() {"value":0}
  b:u8 = buffer.load(t_input,t_i)
  byte:u64 = int.cast(b) {"mode":"wrap"}
  next:usize = int.add.wrap(t_i,one)
  is_reflect:bool = compare.eq(t_mode,zero)
  branch is_reflect reflect(t_input,t_len,next,t_crc,t_mode,byte) other(t_input,t_len,next,t_crc,t_mode,byte)
block reflect(r_input:readbuf,r_len:usize,r_next:usize,r_crc:u64,r_mode:u64,r_byte:u64)
  mix:u64 = bit.xor(r_crc,r_byte)
  value:u64 = call(mix) {"function":"modbus_step"}
  jump loop(r_input,r_len,r_next,value,r_mode)
block other(o_input:readbuf,o_len:usize,o_next:usize,o_crc:u64,o_mode:u64,o_byte:u64)
  ccitt:u64 = const() {"value":1}
  is_ccitt:bool = compare.eq(o_mode,ccitt)
  branch is_ccitt ccitt_step(o_input,o_len,o_next,o_crc,o_mode,o_byte) itu_step(o_input,o_len,o_next,o_crc,o_mode,o_byte)
block ccitt_step(c_input:readbuf,c_len:usize,c_next:usize,c_crc:u64,c_mode:u64,c_byte:u64)
  valuec:u64 = call(c_crc,c_byte) {"function":"native_linux_crc_ccitt_byte_value_v1"}
  jump loop(c_input,c_len,c_next,valuec,c_mode)
block itu_step(i_input:readbuf,i_len:usize,i_next:usize,i_crc:u64,i_mode:u64,i_byte:u64)
  valuei:u64 = call(i_crc,i_byte) {"function":"native_linux_crc_itu_t_byte_value_v1"}
  jump loop(i_input,i_len,i_next,valuei,i_mode)
block done(out:u64)
  ret(out)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn modbus_step(value:u64) -> (u64) effects(trap) entry(start)
block start(value:u64)
  eight:u64 = const() {"value":8}
  jump loop(value,eight)
block loop(v:u64,n:u64)
  zero:u64 = const() {"value":0}
  done:bool = compare.eq(n,zero)
  branch done finish(v) bit(v,n)
block bit(b_v:u64,b_n:u64)
  one:u64 = const() {"value":1}
  z:u64 = const() {"value":0}
  poly:u64 = const() {"value":40961}
  low:u64 = bit.and(b_v,one)
  set:bool = compare.ne(low,z)
  shifted:u64 = int.shr.checked(b_v,one)
  alter:u64 = bit.xor(shifted,poly)
  next:u64 = select(set,alter,shifted)
  remain:u64 = int.sub.wrap(b_n,one)
  jump loop(next,remain)
block finish(out:u64)
  ret(out)
end''')
 return ('\n'.join(z)+'\n').encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=generate()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
