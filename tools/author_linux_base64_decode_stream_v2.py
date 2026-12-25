#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied-value decoder: sentinel accumulator, single packed scan control, two passes."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
PUBLIC='''fn native_linux_base64_decode_v1(output:mutbuf,input:readbuf,padding:u64,variant:u64) -> (u64) effects(read,write,trap) entry(start)
block start(output:mutbuf,input:readbuf,padding:u64,variant:u64)
  raw_n:usize = buffer.len(input)
  n:u64 = int.cast(raw_n) {"mode":"wrap"}
  cap:u64 = const() {"value":262144}
  two:u64 = const() {"value":2}
  n_ok:bool = compare.le(n,cap)
  v_ok:bool = compare.le(variant,two)
  valid:bool = bool.and(n_ok,v_ok)
  branch valid preflight(output,input,padding,variant,n) invalid()
block preflight(p_output:mutbuf,p_input:readbuf,p_padding:u64,p_variant:u64,p_n:u64)
  p_zero:u64 = const() {"value":0}
  p_one:u64 = const() {"value":1}
  p_two:u64 = const() {"value":2}
  p_four:u64 = const() {"value":4}
  p_pad:bool = compare.ne(p_padding,p_zero)
  p_padbit:u64 = select(p_pad,p_two,p_zero)
  p_vbits:u64 = int.shl.checked(p_variant,p_two)
  p_nbits:u64 = int.shl.checked(p_n,p_four)
  p_lo:u64 = bit.or(p_padbit,p_vbits)
  p_ctrl:u64 = bit.or(p_nbits,p_lo)
  p_packed:u64 = call(p_output,p_input,p_ctrl) {"function":"base64_decode_core"}
  p_count:u64 = int.shr.checked(p_packed,p_one)
  p_rawout:usize = buffer.len(p_output)
  p_extent:u64 = int.cast(p_rawout) {"mode":"wrap"}
  p_fits:bool = compare.le(p_count,p_extent)
  branch p_fits replay(p_output,p_input,p_ctrl,p_packed) invalid()
block replay(r_output:mutbuf,r_input:readbuf,r_ctrl:u64,r_packed:u64)
  r_one:u64 = const() {"value":1}
  r_yes:u64 = bit.or(r_ctrl,r_one)
  r_actual:u64 = call(r_output,r_input,r_yes) {"function":"base64_decode_core"}
  r_same:bool = compare.eq(r_actual,r_packed)
  branch r_same finish(r_actual) invalid()
block finish(f_packed:u64)
  f_one:u64 = const() {"value":1}
  f_mask:u64 = bit.and(f_packed,f_one)
  f_ok:bool = compare.eq(f_mask,f_one)
  f_count:u64 = int.shr.checked(f_packed,f_one)
  f_e:u64 = const() {"value":18446744073709551615}
  f_result:u64 = select(f_ok,f_count,f_e)
  ret(f_result)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''
CORE='''fn base64_decode_core(output:mutbuf,input:readbuf,ctrl:u64) -> (u64) effects(read,write,trap) entry(start)
block start(output:mutbuf,input:readbuf,ctrl:u64)
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  jump loop(output,input,ctrl,zero,zero,one)
block loop(l_output:mutbuf,l_input:readbuf,l_ctrl:u64,l_at:u64,l_count:u64,l_acc:u64)
  l_four:u64 = const() {"value":4}
  l_n:u64 = int.shr.checked(l_ctrl,l_four)
  l_rem:u64 = int.sub.wrap(l_n,l_at)
  l_zero:u64 = const() {"value":0}
  l_empty:bool = compare.eq(l_rem,l_zero)
  branch l_empty tail(l_output,l_input,l_ctrl,l_at,l_count,l_acc,l_rem) read(l_output,l_input,l_ctrl,l_at,l_count,l_acc,l_rem)
block read(r_output:mutbuf,r_input:readbuf,r_ctrl:u64,r_at:u64,r_count:u64,r_acc:u64,r_rem:u64)
  r_two:u64 = const() {"value":2}
  r_three:u64 = const() {"value":3}
  r_v0:u64 = int.shr.checked(r_ctrl,r_two)
  r_variant:u64 = bit.and(r_v0,r_three)
  r_digit:u64 = call(r_input,r_at,r_variant) {"function":"base64_read_digit"}
  r_63:u64 = const() {"value":63}
  r_ok:bool = compare.le(r_digit,r_63)
  branch r_ok append(r_output,r_input,r_ctrl,r_at,r_count,r_acc,r_digit) tail(r_output,r_input,r_ctrl,r_at,r_count,r_acc,r_rem)
block append(a_output:mutbuf,a_input:readbuf,a_ctrl:u64,a_at:u64,a_count:u64,a_acc:u64,a_digit:u64)
  a_zero:u64 = const() {"value":0}
  a_one:u64 = const() {"value":1}
  a_three:u64 = const() {"value":3}
  a_six:u64 = const() {"value":6}
  a_limit:u64 = const() {"value":16777216}
  a_shift:u64 = int.shl.checked(a_acc,a_six)
  a_word:u64 = bit.or(a_shift,a_digit)
  a_full:bool = compare.ge(a_word,a_limit)
  a_nbyte:u64 = select(a_full,a_three,a_zero)
  a_writebit:u64 = bit.and(a_ctrl,a_one)
  a_write:bool = compare.ne(a_writebit,a_zero)
  a_writebytes:u64 = select(a_write,a_nbyte,a_zero)
  a_result:u64 = call(a_output,a_count,a_word,a_writebytes) {"function":"base64_write_word"}
  a_nextat:u64 = int.add.wrap(a_at,a_one)
  a_nextcount:u64 = int.add.wrap(a_count,a_nbyte)
  a_nextacc:u64 = select(a_full,a_one,a_word)
  jump loop(a_output,a_input,a_ctrl,a_nextat,a_nextcount,a_nextacc)
block tail(t_output:mutbuf,t_input:readbuf,t_ctrl:u64,t_at:u64,t_count:u64,t_acc:u64,t_rem:u64)
  t_zero:u64 = const() {"value":0}
  t_one:u64 = const() {"value":1}
  t_two:u64 = const() {"value":2}
  t_three:u64 = const() {"value":3}
  t_24:u64 = const() {"value":24}
  t_26:u64 = const() {"value":26}
  t_padbit:u64 = bit.and(t_ctrl,t_two)
  t_pad:bool = compare.ne(t_padbit,t_zero)
  t_unit:u64 = call(t_input,t_at,t_rem,t_acc,t_pad) {"function":"base64_tail"}
  t_count0:u64 = int.shr.checked(t_unit,t_24)
  t_bytes:u64 = bit.and(t_count0,t_three)
  t_ok:u64 = int.shr.checked(t_unit,t_26)
  t_writebit:u64 = bit.and(t_ctrl,t_one)
  t_write:bool = compare.ne(t_writebit,t_zero)
  t_writebytes:u64 = select(t_write,t_bytes,t_zero)
  t_result:u64 = call(t_output,t_count,t_unit,t_writebytes) {"function":"base64_write_word"}
  t_total:u64 = int.add.wrap(t_count,t_bytes)
  t_shift:u64 = int.mul.wrap(t_total,t_two)
  t_packed:u64 = int.add.wrap(t_shift,t_ok)
  ret(t_packed)
end
'''
TAIL='''fn base64_tail(input:readbuf,at:u64,rem:u64,acc:u64,pad:bool) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,at:u64,rem:u64,acc:u64,pad:bool)
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  emptyacc:bool = compare.eq(acc,one)
  emptyrem:bool = compare.eq(rem,zero)
  empty:bool = bool.and(emptyacc,emptyrem)
  branch empty good_empty() classify(input,at,rem,acc,pad)
block classify(c_input:readbuf,c_at:u64,c_rem:u64,c_acc:u64,c_pad:bool)
  c_2digits:u64 = const() {"value":4096}
  c_3digits:u64 = const() {"value":262144}
  c_15:u64 = const() {"value":15}
  c_3:u64 = const() {"value":3}
  c_zero:u64 = const() {"value":0}
  c_one:u64 = const() {"value":1}
  c_two:u64 = const() {"value":2}
  c_has:bool = compare.ge(c_acc,c_2digits)
  c_three:bool = compare.ge(c_acc,c_3digits)
  c_mask:u64 = select(c_three,c_3,c_15)
  c_low:u64 = bit.and(c_acc,c_mask)
  c_canon:bool = compare.eq(c_low,c_zero)
  c_valid:bool = bool.and(c_has,c_canon)
  c_bytes:u64 = select(c_three,c_two,c_one)
  c_expected0:u64 = int.sub.wrap(c_3,c_bytes)
  c_expected:u64 = select(c_pad,c_expected0,c_zero)
  c_same:bool = compare.eq(c_rem,c_expected)
  c_ok:bool = bool.and(c_valid,c_same)
  branch c_ok verify(c_input,c_at,c_rem,c_acc,c_bytes) bad()
block verify(v_input:readbuf,v_at:u64,v_rem:u64,v_acc:u64,v_bytes:u64)
  v_zero:u64 = const() {"value":0}
  v_empty:bool = compare.eq(v_rem,v_zero)
  branch v_empty word(v_acc,v_bytes) equal(v_input,v_at,v_rem,v_acc,v_bytes)
block equal(e_input:readbuf,e_at:u64,e_rem:u64,e_acc:u64,e_bytes:u64)
  e_addr:usize = int.cast(e_at) {"mode":"wrap"}
  e_raw:u8 = buffer.load(e_input,e_addr)
  e_eq:u8 = const() {"value":61}
  e_ok:bool = compare.eq(e_raw,e_eq)
  branch e_ok last(e_input,e_at,e_rem,e_acc,e_bytes) bad()
block last(l_input:readbuf,l_at:u64,l_rem:u64,l_acc:u64,l_bytes:u64)
  l_one:u64 = const() {"value":1}
  l_single:bool = compare.eq(l_rem,l_one)
  branch l_single word(l_acc,l_bytes) equal2(l_input,l_at,l_acc,l_bytes)
block equal2(q_input:readbuf,q_at:u64,q_acc:u64,q_bytes:u64)
  q_one:u64 = const() {"value":1}
  q_next:u64 = int.add.wrap(q_at,q_one)
  q_addr:usize = int.cast(q_next) {"mode":"wrap"}
  q_raw:u8 = buffer.load(q_input,q_addr)
  q_eq:u8 = const() {"value":61}
  q_ok:bool = compare.eq(q_raw,q_eq)
  branch q_ok word(q_acc,q_bytes) bad()
block word(w_acc:u64,w_bytes:u64)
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
  ret(w_result)
block good_empty()
  good:u64 = const() {"value":67108864}
  ret(good)
block bad()
  bad:u64 = const() {"value":0}
  ret(bad)
end
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_base64_decode_compact_v1.hepta').read_text();assert sha(s.encode())=='ec09a5e8c3ccba7a16d514f592bc8468a7956d2664ae70dc108eb2149715f1ae';a0=s.index('fn native_linux_base64_decode_v1(');a1=s.index('fn base64_write_word(');out=s[:a0]+PUBLIC+CORE+TAIL+s[a1:];path=R/'src/linux_base64_decode_stream_v2.hepta'
 if a.check:assert path.read_text()==out
 else:path.write_text(out)
 print(sha(out.encode()))
if __name__=='__main__':main()
