#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-ABI independent finite Dhrystone copied-string candidate with one bounded pass."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OLD=R/'src/linux_dhry_supplied_func2_v1.hepta';OUT=R/'src/linux_dhry_supplied_func2_stack_alt_v1.hepta'
def generate():
 raw=OLD.read_bytes();assert hashlib.sha256(raw).hexdigest()=='48a842af60683b436d6e077196fe0482d8b7a596f5492806bf3fc9da3c237f88'
 s=raw.decode().replace('import native_linux_strcmp_v1(readbuf,readbuf) -> (u64) effects(read,trap)\n','')
 a=s.index('block compare(');b=s.index('block result(',a)
 loop='''block compare(c_a:readbuf,c_b:readbuf,c_prior:i64,c_ch:u64)
  c_zero:usize = const() {"value":0}
  c_flags:u64 = const() {"value":0}
  jump loop(c_a,c_b,c_prior,c_ch,c_zero,c_flags)
block loop(l_a:readbuf,l_b:readbuf,l_prior:i64,l_ch:u64,l_i:usize,l_flags:u64)
  l_cap:usize = const() {"value":31}
  l_more:bool = compare.lt(l_i,l_cap)
  branch l_more observe(l_a,l_b,l_prior,l_ch,l_i,l_flags) finish(l_prior,l_ch,l_flags)
block observe(o_a:readbuf,o_b:readbuf,o_prior:i64,o_ch:u64,o_i:usize,o_flags:u64)
  o_zero:u64 = const() {"value":0}
  o_one:u64 = const() {"value":1}
  o_two:u64 = const() {"value":2}
  o_four:u64 = const() {"value":4}
  o_eight:u64 = const() {"value":8}
  o_nexti:usize = const() {"value":1}
  o_ab:u8 = buffer.load(o_a,o_i)
  o_bb:u8 = buffer.load(o_b,o_i)
  o_av:u64 = int.cast(o_ab) {"mode":"wrap"}
  o_bv:u64 = int.cast(o_bb) {"mode":"wrap"}
  o_a_zero:bool = compare.eq(o_av,o_zero)
  o_b_zero:bool = compare.eq(o_bv,o_zero)
  o_a_flag:u64 = select(o_a_zero,o_one,o_zero)
  o_b_flag:u64 = select(o_b_zero,o_two,o_zero)
  o_seen:u64 = bit.or(o_a_flag,o_b_flag)
  o_after_seen:u64 = bit.or(o_flags,o_seen)
  o_old_decided:u64 = bit.and(o_flags,o_four)
  o_undecided:bool = compare.eq(o_old_decided,o_zero)
  o_diff:bool = compare.ne(o_av,o_bv)
  o_unequal_or_end:bool = bool.or(o_diff,o_a_zero)
  o_decide:bool = bool.and(o_undecided,o_unequal_or_end)
  o_greater:bool = compare.gt(o_av,o_bv)
  o_greater_flag:u64 = select(o_greater,o_eight,o_zero)
  o_decision:u64 = bit.or(o_four,o_greater_flag)
  o_add:u64 = select(o_decide,o_decision,o_zero)
  o_nextflags:u64 = bit.or(o_after_seen,o_add)
  o_index:usize = int.add.wrap(o_i,o_nexti)
  jump loop(o_a,o_b,o_prior,o_ch,o_index,o_nextflags)
block finish(fin_f_prior:i64,fin_f_ch:u64,fin_f_flags:u64)
  fin_three:u64 = const() {"value":3}
  fin_eight:u64 = const() {"value":8}
  fin_zero:u64 = const() {"value":0}
  fin_one:u64 = const() {"value":1}
  fin_seen:u64 = bit.and(fin_f_flags,fin_three)
  fin_both:bool = compare.eq(fin_seen,fin_three)
  fin_gflag:u64 = bit.and(fin_f_flags,fin_eight)
  fin_greater:bool = compare.eq(fin_gflag,fin_eight)
  fin_cmp:u64 = select(fin_greater,fin_one,fin_zero)
  branch fin_both result(fin_cmp,fin_f_prior,fin_f_ch) invalid()
'''
 return (s[:a]+loop+s[b:]).encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=generate()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
