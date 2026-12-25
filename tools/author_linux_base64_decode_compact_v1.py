#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compact ordinary copied-byte decoder: validated group result separates scanning and replay."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def fn(s,name):
 a=s.index('fn '+name+'(');b=s.index('\nend\n',a)+5;return s[a:b]
CORE='''fn base64_decode_core(output:mutbuf,input:readbuf,pad:bool,variant:u64,n:u64,write:bool) -> (u64) effects(read,write,trap) entry(start)
block start(output:mutbuf,input:readbuf,pad:bool,variant:u64,n:u64,write:bool)
  zero:u64 = const() {"value":0}
  jump scan(output,input,pad,variant,n,write,zero,zero)
block scan(s_output:mutbuf,s_input:readbuf,s_pad:bool,s_variant:u64,s_n:u64,s_write:bool,s_at:u64,s_count:u64)
  s_rem:u64 = int.sub.wrap(s_n,s_at)
  s_zero:u64 = const() {"value":0}
  s_empty:bool = compare.eq(s_rem,s_zero)
  branch s_empty success(s_count) group(s_output,s_input,s_pad,s_variant,s_n,s_write,s_at,s_count,s_rem)
block group(g_output:mutbuf,g_input:readbuf,g_pad:bool,g_variant:u64,g_n:u64,g_write:bool,g_at:u64,g_count:u64,g_rem:u64)
  g_unit:u64 = call(g_input,g_at,g_rem,g_pad,g_variant) {"function":"base64_group"}
  g_shift:u64 = const() {"value":24}
  g_bytes:u64 = int.shr.checked(g_unit,g_shift)
  g_zero:u64 = const() {"value":0}
  g_valid:bool = compare.ne(g_bytes,g_zero)
  branch g_valid replay(g_output,g_input,g_pad,g_variant,g_n,g_write,g_at,g_count,g_unit,g_bytes) error(g_count)
block replay(r_output:mutbuf,r_input:readbuf,r_pad:bool,r_variant:u64,r_n:u64,r_write:bool,r_at:u64,r_count:u64,r_unit:u64,r_bytes:u64)
  branch r_write emit(r_output,r_input,r_pad,r_variant,r_n,r_write,r_at,r_count,r_unit,r_bytes) advance(r_output,r_input,r_pad,r_variant,r_n,r_write,r_at,r_count,r_bytes)
block emit(e_output:mutbuf,e_input:readbuf,e_pad:bool,e_variant:u64,e_n:u64,e_write:bool,e_at:u64,e_count:u64,e_unit:u64,e_bytes:u64)
  e_w:u64 = call(e_output,e_count,e_unit,e_bytes) {"function":"base64_write_word"}
  jump advance(e_output,e_input,e_pad,e_variant,e_n,e_write,e_at,e_count,e_bytes)
block advance(a_output:mutbuf,a_input:readbuf,a_pad:bool,a_variant:u64,a_n:u64,a_write:bool,a_at:u64,a_count:u64,a_bytes:u64)
  a_total:u64 = int.add.wrap(a_count,a_bytes)
  a_three:u64 = const() {"value":3}
  a_four:u64 = const() {"value":4}
  a_next:u64 = int.add.wrap(a_at,a_four)
  a_full:bool = compare.eq(a_bytes,a_three)
  branch a_full scan(a_output,a_input,a_pad,a_variant,a_n,a_write,a_next,a_total) success(a_total)
block success(ok_count:u64)
  ok_two:u64 = const() {"value":2}
  ok_one:u64 = const() {"value":1}
  ok_shift:u64 = int.mul.wrap(ok_count,ok_two)
  ok_packed:u64 = int.add.wrap(ok_shift,ok_one)
  ret(ok_packed)
block error(err_count:u64)
  err_two:u64 = const() {"value":2}
  err_packed:u64 = int.mul.wrap(err_count,err_two)
  ret(err_packed)
end
'''
GROUP='''fn base64_group(input:readbuf,at:u64,rem:u64,pad:bool,variant:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,at:u64,rem:u64,pad:bool,variant:u64)
  four:u64 = const() {"value":4}
  full:bool = compare.ge(rem,four)
  branch full quad(input,at,rem,pad,variant) short(input,at,rem,pad,variant)
block quad(q_input:readbuf,q_at:u64,q_rem:u64,q_pad:bool,q_variant:u64)
  q_one:u64 = const() {"value":1}
  q_two:u64 = const() {"value":2}
  q_three:u64 = const() {"value":3}
  q_p1:u64 = int.add.wrap(q_at,q_one)
  q_p2:u64 = int.add.wrap(q_at,q_two)
  q_p3:u64 = int.add.wrap(q_at,q_three)
  q_v0:u64 = call(q_input,q_at,q_variant) {"function":"base64_read_digit"}
  q_v1:u64 = call(q_input,q_p1,q_variant) {"function":"base64_read_digit"}
  q_v2:u64 = call(q_input,q_p2,q_variant) {"function":"base64_read_digit"}
  q_v3:u64 = call(q_input,q_p3,q_variant) {"function":"base64_read_digit"}
  q_ab:u64 = bit.or(q_v0,q_v1)
  q_cd:u64 = bit.or(q_v2,q_v3)
  q_all:u64 = bit.or(q_ab,q_cd)
  q_63:u64 = const() {"value":63}
  q_ok:bool = compare.le(q_all,q_63)
  branch q_ok full_word(q_v0,q_v1,q_v2,q_v3) padded(q_input,q_rem,q_pad,q_p2,q_p3,q_v0,q_v1,q_v2)
block full_word(f_v0:u64,f_v1:u64,f_v2:u64,f_v3:u64)
  f_18:u64 = const() {"value":18}
  f_12:u64 = const() {"value":12}
  f_6:u64 = const() {"value":6}
  f_n:u64 = const() {"value":50331648}
  f_a:u64 = int.shl.checked(f_v0,f_18)
  f_b:u64 = int.shl.checked(f_v1,f_12)
  f_c:u64 = int.shl.checked(f_v2,f_6)
  f_ab:u64 = bit.or(f_a,f_b)
  f_cd:u64 = bit.or(f_c,f_v3)
  f_word:u64 = bit.or(f_ab,f_cd)
  f_result:u64 = bit.or(f_word,f_n)
  ret(f_result)
block padded(p_input:readbuf,p_rem:u64,p_pad:bool,p_p2:u64,p_p3:u64,p_v0:u64,p_v1:u64,p_v2:u64)
  p_four:u64 = const() {"value":4}
  p_last:bool = compare.eq(p_rem,p_four)
  p_ok:bool = bool.and(p_pad,p_last)
  branch p_ok check_equal(p_input,p_p2,p_p3,p_v0,p_v1,p_v2) bad()
block check_equal(e_input:readbuf,e_p2:u64,e_p3:u64,e_v0:u64,e_v1:u64,e_v2:u64)
  e_a:usize = int.cast(e_p3) {"mode":"wrap"}
  e_raw:u8 = buffer.load(e_input,e_a)
  e_equal:u8 = const() {"value":61}
  e_ok:bool = compare.eq(e_raw,e_equal)
  branch e_ok pad_size(e_input,e_p2,e_v0,e_v1,e_v2) bad()
block pad_size(z_input:readbuf,z_p2:u64,z_v0:u64,z_v1:u64,z_v2:u64)
  z_a:usize = int.cast(z_p2) {"mode":"wrap"}
  z_raw:u8 = buffer.load(z_input,z_a)
  z_equal:u8 = const() {"value":61}
  z_double:bool = compare.eq(z_raw,z_equal)
  branch z_double tail_two(z_v0,z_v1) tail_three(z_v0,z_v1,z_v2)
block short(s_input:readbuf,s_at:u64,s_rem:u64,s_pad:bool,s_variant:u64)
  s_one:u64 = const() {"value":1}
  s_short:bool = compare.eq(s_rem,s_one)
  s_bad:bool = bool.or(s_pad,s_short)
  branch s_bad bad() short_digits(s_input,s_at,s_rem,s_variant)
block short_digits(d_input:readbuf,d_at:u64,d_rem:u64,d_variant:u64)
  d_one:u64 = const() {"value":1}
  d_two:u64 = const() {"value":2}
  d_p1:u64 = int.add.wrap(d_at,d_one)
  d_v0:u64 = call(d_input,d_at,d_variant) {"function":"base64_read_digit"}
  d_v1:u64 = call(d_input,d_p1,d_variant) {"function":"base64_read_digit"}
  d_short:bool = compare.eq(d_rem,d_two)
  branch d_short tail_two(d_v0,d_v1) short_three(d_input,d_at,d_variant,d_v0,d_v1)
block short_three(t_input:readbuf,t_at:u64,t_variant:u64,t_v0:u64,t_v1:u64)
  t_two:u64 = const() {"value":2}
  t_p2:u64 = int.add.wrap(t_at,t_two)
  t_v2:u64 = call(t_input,t_p2,t_variant) {"function":"base64_read_digit"}
  jump tail_three(t_v0,t_v1,t_v2)
block tail_two(a_v0:u64,a_v1:u64)
  a_63:u64 = const() {"value":63}
  a_15:u64 = const() {"value":15}
  a_zero:u64 = const() {"value":0}
  a_pair:u64 = bit.or(a_v0,a_v1)
  a_valid:bool = compare.le(a_pair,a_63)
  a_low:u64 = bit.and(a_v1,a_15)
  a_canon:bool = compare.eq(a_low,a_zero)
  a_ok:bool = bool.and(a_valid,a_canon)
  branch a_ok word_two(a_v0,a_v1) bad()
block word_two(w_v0:u64,w_v1:u64)
  w_18:u64 = const() {"value":18}
  w_12:u64 = const() {"value":12}
  w_n:u64 = const() {"value":16777216}
  w_a:u64 = int.shl.checked(w_v0,w_18)
  w_b:u64 = int.shl.checked(w_v1,w_12)
  w_word:u64 = bit.or(w_a,w_b)
  w_result:u64 = bit.or(w_word,w_n)
  ret(w_result)
block tail_three(b_v0:u64,b_v1:u64,b_v2:u64)
  b_63:u64 = const() {"value":63}
  b_3:u64 = const() {"value":3}
  b_zero:u64 = const() {"value":0}
  b_pair:u64 = bit.or(b_v0,b_v1)
  b_all:u64 = bit.or(b_pair,b_v2)
  b_valid:bool = compare.le(b_all,b_63)
  b_low:u64 = bit.and(b_v2,b_3)
  b_canon:bool = compare.eq(b_low,b_zero)
  b_ok:bool = bool.and(b_valid,b_canon)
  branch b_ok word_three(b_v0,b_v1,b_v2) bad()
block word_three(c_v0:u64,c_v1:u64,c_v2:u64)
  c_18:u64 = const() {"value":18}
  c_12:u64 = const() {"value":12}
  c_6:u64 = const() {"value":6}
  c_n:u64 = const() {"value":33554432}
  c_a:u64 = int.shl.checked(c_v0,c_18)
  c_b:u64 = int.shl.checked(c_v1,c_12)
  c_c:u64 = int.shl.checked(c_v2,c_6)
  c_ab:u64 = bit.or(c_a,c_b)
  c_word:u64 = bit.or(c_ab,c_c)
  c_result:u64 = bit.or(c_word,c_n)
  ret(c_result)
block bad()
  bad_zero:u64 = const() {"value":0}
  ret(bad_zero)
end
'''
DIGIT='''fn base64_read_digit(input:readbuf,at:u64,variant:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,at:u64,variant:u64)
  addr:usize = int.cast(at) {"mode":"wrap"}
  raw:u8 = buffer.load(input,addr)
  val:u64 = int.cast(raw) {"mode":"wrap"}
  upper:u64 = const() {"value":65}
  limit:u64 = const() {"value":25}
  off:u64 = int.sub.wrap(val,upper)
  ok:bool = compare.le(off,limit)
  branch ok done(off) lower(val,variant)
block lower(l_val:u64,l_variant:u64)
  l_base:u64 = const() {"value":97}
  l_lim:u64 = const() {"value":25}
  l_add:u64 = const() {"value":26}
  l_off:u64 = int.sub.wrap(l_val,l_base)
  l_ok:bool = compare.le(l_off,l_lim)
  l_result:u64 = int.add.wrap(l_off,l_add)
  branch l_ok done(l_result) numeral(l_val,l_variant)
block numeral(n_val:u64,n_variant:u64)
  n_base:u64 = const() {"value":48}
  n_lim:u64 = const() {"value":9}
  n_add:u64 = const() {"value":52}
  n_off:u64 = int.sub.wrap(n_val,n_base)
  n_ok:bool = compare.le(n_off,n_lim)
  n_result:u64 = int.add.wrap(n_off,n_add)
  branch n_ok done(n_result) special(n_val,n_variant)
block special(s_val:u64,s_variant:u64)
  s_one:u64 = const() {"value":1}
  s_two:u64 = const() {"value":2}
  s_plus:u64 = const() {"value":43}
  s_dash:u64 = const() {"value":45}
  s_slash:u64 = const() {"value":47}
  s_under:u64 = const() {"value":95}
  s_comma:u64 = const() {"value":44}
  s_62:u64 = const() {"value":62}
  s_63:u64 = const() {"value":63}
  s_bad:u64 = const() {"value":64}
  s_url:bool = compare.eq(s_variant,s_one)
  s_imap:bool = compare.eq(s_variant,s_two)
  s_c62:u64 = select(s_url,s_dash,s_plus)
  s_c63a:u64 = select(s_url,s_under,s_slash)
  s_c63:u64 = select(s_imap,s_comma,s_c63a)
  s_ok62:bool = compare.eq(s_val,s_c62)
  s_ok63:bool = compare.eq(s_val,s_c63)
  s_x:u64 = select(s_ok63,s_63,s_bad)
  s_result:u64 = select(s_ok62,s_62,s_x)
  jump done(s_result)
block done(d_val:u64)
  ret(d_val)
end
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_base64_v1.hepta').read_text();assert sha(s.encode())=='84d69fcb907a69cccfaf6bc7989b980d9b38213874773462497a2751620013ea';out=s.replace(fn(s,'base64_decode_core'),CORE+GROUP).replace(fn(s,'base64_read_digit'),DIGIT);assert out[:out.index('fn base64_decode_core(')]==s[:s.index('fn base64_decode_core(')] and fn(out,'base64_write_word')==fn(s,'base64_write_word');path=R/'src/linux_base64_decode_compact_v1.hepta'
 if a.check:assert path.read_text()==out
 else:path.write_text(out)
 print(sha(out.encode()))
if __name__=='__main__':main()
