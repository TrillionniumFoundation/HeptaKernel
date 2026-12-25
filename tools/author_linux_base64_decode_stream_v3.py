#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep scan and tail sibling calls, packed stop position/accumulator; no extra nested tail frame."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def rep(s,a,b):assert s.count(a)==1;return s.replace(a,b)
SCAN='''fn base64_decode_core(output:mutbuf,input:readbuf,ctrl:u64) -> (u64) effects(read,write,trap) entry(start)
block start(output:mutbuf,input:readbuf,ctrl:u64)
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  jump loop(output,input,ctrl,zero,one)
block loop(l_output:mutbuf,l_input:readbuf,l_ctrl:u64,l_at:u64,l_acc:u64)
  l_four:u64 = const() {"value":4}
  l_n:u64 = int.shr.checked(l_ctrl,l_four)
  l_empty:bool = compare.eq(l_at,l_n)
  branch l_empty stop(l_at,l_acc) read(l_output,l_input,l_ctrl,l_at,l_acc)
block read(r_output:mutbuf,r_input:readbuf,r_ctrl:u64,r_at:u64,r_acc:u64)
  r_two:u64 = const() {"value":2}
  r_three:u64 = const() {"value":3}
  r_v0:u64 = int.shr.checked(r_ctrl,r_two)
  r_variant:u64 = bit.and(r_v0,r_three)
  r_addr:usize = int.cast(r_at) {"mode":"wrap"}
  r_raw:u8 = buffer.load(r_input,r_addr)
  r_val:u64 = int.cast(r_raw) {"mode":"wrap"}
  r_digit:u64 = call(r_val,r_variant) {"function":"base64_read_digit"}
  r_63:u64 = const() {"value":63}
  r_ok:bool = compare.le(r_digit,r_63)
  branch r_ok append(r_output,r_input,r_ctrl,r_at,r_acc,r_digit) stop(r_at,r_acc)
block append(a_output:mutbuf,a_input:readbuf,a_ctrl:u64,a_at:u64,a_acc:u64,a_digit:u64)
  a_zero:u64 = const() {"value":0}
  a_one:u64 = const() {"value":1}
  a_two:u64 = const() {"value":2}
  a_three:u64 = const() {"value":3}
  a_six:u64 = const() {"value":6}
  a_limit:u64 = const() {"value":16777216}
  a_shift:u64 = int.shl.checked(a_acc,a_six)
  a_word:u64 = bit.or(a_shift,a_digit)
  a_full:bool = compare.ge(a_word,a_limit)
  a_writebit:u64 = bit.and(a_ctrl,a_one)
  a_write:bool = compare.ne(a_writebit,a_zero)
  a_emit:bool = bool.and(a_full,a_write)
  a_bytes:u64 = select(a_emit,a_three,a_zero)
  a_group:u64 = int.shr.checked(a_at,a_two)
  a_pos:u64 = int.mul.wrap(a_group,a_three)
  a_result:u64 = call(a_output,a_pos,a_word,a_bytes) {"function":"base64_write_word"}
  a_nextat:u64 = int.add.wrap(a_at,a_one)
  a_nextacc:u64 = select(a_full,a_one,a_word)
  jump loop(a_output,a_input,a_ctrl,a_nextat,a_nextacc)
block stop(s_at:u64,s_acc:u64)
  s_24:u64 = const() {"value":24}
  s_high:u64 = int.shl.checked(s_at,s_24)
  s_packed:u64 = bit.or(s_high,s_acc)
  ret(s_packed)
end
fn base64_decode_finish(output:mutbuf,input:readbuf,ctrl:u64,state:u64) -> (u64) effects(read,write,trap) entry(start)
block start(output:mutbuf,input:readbuf,ctrl:u64,state:u64)
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  three:u64 = const() {"value":3}
  four:u64 = const() {"value":4}
  c24:u64 = const() {"value":24}
  c26:u64 = const() {"value":26}
  mask:u64 = const() {"value":16777215}
  at:u64 = int.shr.checked(state,c24)
  acc:u64 = bit.and(state,mask)
  n:u64 = int.shr.checked(ctrl,four)
  rem:u64 = int.sub.wrap(n,at)
  group:u64 = int.shr.checked(at,two)
  count:u64 = int.mul.wrap(group,three)
  padbit:u64 = bit.and(ctrl,two)
  pad:bool = compare.ne(padbit,zero)
  unit:u64 = call(input,at,rem,acc,pad) {"function":"base64_tail"}
  count0:u64 = int.shr.checked(unit,c24)
  bytes:u64 = bit.and(count0,three)
  ok:u64 = int.shr.checked(unit,c26)
  writebit:u64 = bit.and(ctrl,one)
  write:bool = compare.ne(writebit,zero)
  writebytes:u64 = select(write,bytes,zero)
  result:u64 = call(output,count,unit,writebytes) {"function":"base64_write_word"}
  total:u64 = int.add.wrap(count,bytes)
  shift:u64 = int.mul.wrap(total,two)
  packed:u64 = int.add.wrap(shift,ok)
  ret(packed)
end
'''
DIGIT='''fn base64_read_digit(val:u64,variant:u64) -> (u64) effects() entry(start)
block start(val:u64,variant:u64)
  c32:u64 = const() {"value":32}
  c97:u64 = const() {"value":97}
  c25:u64 = const() {"value":25}
  c26:u64 = const() {"value":26}
  zero:u64 = const() {"value":0}
  folded:u64 = bit.or(val,c32)
  off:u64 = int.sub.wrap(folded,c97)
  letter:bool = compare.le(off,c25)
  lbit:u64 = bit.and(val,c32)
  lower:bool = compare.ne(lbit,zero)
  extra:u64 = select(lower,c26,zero)
  lresult:u64 = int.add.wrap(off,extra)
  branch letter done(lresult) numeral(val,variant)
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
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_base64_decode_stream_v2.hepta').read_text();assert sha(s.encode())=='65befac7fe8953aaf5f62136ee7e5beaf160d2180b51bcd3fecb9cfa7b07049d'
 s=rep(s,'  p_packed:u64 = call(p_output,p_input,p_ctrl) {"function":"base64_decode_core"}','  p_state:u64 = call(p_output,p_input,p_ctrl) {"function":"base64_decode_core"}\n  p_packed:u64 = call(p_output,p_input,p_ctrl,p_state) {"function":"base64_decode_finish"}')
 s=rep(s,'  r_actual:u64 = call(r_output,r_input,r_yes) {"function":"base64_decode_core"}','  r_state:u64 = call(r_output,r_input,r_yes) {"function":"base64_decode_core"}\n  r_actual:u64 = call(r_output,r_input,r_yes,r_state) {"function":"base64_decode_finish"}')
 start=s.index('fn base64_decode_core(');end=s.index('fn base64_tail(');s=s[:start]+SCAN+s[end:];start=s.index('fn base64_read_digit(');s=s[:start]+DIGIT;path=R/'src/linux_base64_decode_stream_v3.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
