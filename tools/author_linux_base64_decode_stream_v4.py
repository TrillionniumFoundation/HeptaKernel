#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Factor control bounds and loop exact zero-to-two trailing equals to reduce fixed frames."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
PUBLIC_PREFIX='''fn native_linux_base64_decode_v1(output:mutbuf,input:readbuf,padding:u64,variant:u64) -> (u64) effects(read,write,trap) entry(start)
block start(output:mutbuf,input:readbuf,padding:u64,variant:u64)
  raw_n:usize = buffer.len(input)
  n:u64 = int.cast(raw_n) {"mode":"wrap"}
  ctrl:u64 = call(n,padding,variant) {"function":"base64_decode_control"}
  high:u64 = const() {"value":9223372036854775808}
  valid:bool = compare.ne(ctrl,high)
  branch valid preflight(output,input,ctrl) invalid()
block preflight(p_output:mutbuf,p_input:readbuf,p_ctrl:u64)
  p_one:u64 = const() {"value":1}
'''
CTRL='''fn base64_decode_control(n:u64,padding:u64,variant:u64) -> (u64) effects(trap) entry(start)
block start(n:u64,padding:u64,variant:u64)
  cap:u64 = const() {"value":262144}
  two:u64 = const() {"value":2}
  n_ok:bool = compare.le(n,cap)
  v_ok:bool = compare.le(variant,two)
  valid:bool = bool.and(n_ok,v_ok)
  branch valid pack(n,padding,variant) invalid()
block pack(p_n:u64,p_padding:u64,p_variant:u64)
  p_zero:u64 = const() {"value":0}
  p_two:u64 = const() {"value":2}
  p_four:u64 = const() {"value":4}
  p_pad:bool = compare.ne(p_padding,p_zero)
  p_padbit:u64 = select(p_pad,p_two,p_zero)
  p_vbits:u64 = int.shl.checked(p_variant,p_two)
  p_nbits:u64 = int.shl.checked(p_n,p_four)
  p_lo:u64 = bit.or(p_padbit,p_vbits)
  p_ctrl:u64 = bit.or(p_nbits,p_lo)
  ret(p_ctrl)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''
TAIL_LOOP='''block word(w_input:readbuf,w_at:u64,w_rem:u64,w_acc:u64,w_bytes:u64)
  w_3:u64 = const() {"value":3}
  w_six:u64 = const() {"value":6}
  w_24:u64 = const() {"value":24}
  w_mask:u64 = const() {"value":16777215}
  w_ok:u64 = const() {"value":67108864}
  w_remainder:u64 = int.sub.wrap(w_3,w_bytes)
  w_shift:u64 = int.mul.wrap(w_remainder,w_six)
  w_word0:u64 = int.shl.checked(w_acc,w_shift)
  w_word:u64 = bit.and(w_word0,w_mask)
  w_info:u64 = int.shl.checked(w_bytes,w_24)
  w_comb:u64 = bit.or(w_word,w_info)
  w_result:u64 = bit.or(w_comb,w_ok)
  jump verify(w_input,w_at,w_rem,w_result)
block verify(v_input:readbuf,v_at:u64,v_rem:u64,v_result:u64)
  v_zero:u64 = const() {"value":0}
  v_empty:bool = compare.eq(v_rem,v_zero)
  branch v_empty done(v_result) equal(v_input,v_at,v_rem,v_result)
block equal(e_input:readbuf,e_at:u64,e_rem:u64,e_result:u64)
  e_addr:usize = int.cast(e_at) {"mode":"wrap"}
  e_raw:u8 = buffer.load(e_input,e_addr)
  e_eq:u8 = const() {"value":61}
  e_ok:bool = compare.eq(e_raw,e_eq)
  e_one:u64 = const() {"value":1}
  e_next:u64 = int.add.wrap(e_at,e_one)
  e_left:u64 = int.sub.wrap(e_rem,e_one)
  branch e_ok verify(e_input,e_next,e_left,e_result) bad()
block done(d_result:u64)
  ret(d_result)
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_base64_decode_stream_v3.hepta').read_text();assert sha(s.encode())=='b000263b2cf76697598590847758544ed513462b1066d1ba66c665b413f0b8ec'
 start=s.index('fn native_linux_base64_decode_v1(');end=s.index('  p_state:u64 =',start);s=s[:start]+PUBLIC_PREFIX+s[end:];at=s.index('fn base64_decode_core(');s=s[:at]+CTRL+s[at:]
 s=s.replace('branch c_ok verify(c_input,c_at,c_rem,c_acc,c_bytes) bad()','branch c_ok word(c_input,c_at,c_rem,c_acc,c_bytes) bad()');at=s.index('block verify(',s.index('fn base64_tail('));end=s.index('block good_empty()',at);s=s[:at]+TAIL_LOOP+s[end:];path=R/'src/linux_base64_decode_stream_v4.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
