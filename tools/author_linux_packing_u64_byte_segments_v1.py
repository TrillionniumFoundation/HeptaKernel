#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary anonymous bit-field projection by exact contiguous segments within each byte."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
PACK='''block loop(l_input:mutbuf,l_size:u64,l_value:u64,l_end:u64,l_width:u64,l_quirks:u64,l_i:u64)
  l_more:bool = compare.lt(l_i,l_width)
  branch l_more write_segment(l_input,l_size,l_value,l_end,l_width,l_quirks,l_i) done()
block write_segment(w_input:mutbuf,w_size:u64,w_value:u64,w_end:u64,w_width:u64,w_quirks:u64,w_i:u64)
  w_zero:u64 = const() {"value":0}
  w_one:u64 = const() {"value":1}
  w_three:u64 = const() {"value":3}
  w_seven:u64 = const() {"value":7}
  w_eight:u64 = const() {"value":8}
  w_255:u64 = const() {"value":255}
  w_logical:u64 = int.add.wrap(w_end,w_i)
  w_box:u64 = int.shr.checked(w_logical,w_three)
  w_addr0:u64 = call(w_box,w_size,w_quirks) {"function":"box_addr"}
  w_off:u64 = bit.and(w_logical,w_seven)
  w_room:u64 = int.sub.wrap(w_eight,w_off)
  w_rem:u64 = int.sub.wrap(w_width,w_i)
  w_short:bool = compare.lt(w_rem,w_room)
  w_n:u64 = select(w_short,w_rem,w_room)
  w_top:u64 = int.shl.checked(w_one,w_n)
  w_mask:u64 = int.sub.wrap(w_top,w_one)
  w_lmask:u64 = int.shl.checked(w_mask,w_off)
  w_rpos:u64 = int.sub.wrap(w_room,w_n)
  w_rmask:u64 = int.shl.checked(w_mask,w_rpos)
  w_flag:u64 = bit.and(w_quirks,w_one)
  w_reverse:bool = compare.ne(w_flag,w_zero)
  w_phys_mask:u64 = select(w_reverse,w_rmask,w_lmask)
  w_invmask:u64 = bit.xor(w_phys_mask,w_255)
  w_shifted:u64 = int.shr.checked(w_value,w_i)
  w_segment:u64 = bit.and(w_shifted,w_mask)
  w_logpiece:u64 = int.shl.checked(w_segment,w_off)
  w_revp:u64 = call(w_logpiece) {"function":"reverse8"}
  w_piece:u64 = select(w_reverse,w_revp,w_logpiece)
  w_addr:usize = int.cast(w_addr0) {"mode":"wrap"}
  w_view:readbuf = borrow.read(w_input)
  w_old8:u8 = buffer.load(w_view,w_addr)
  _ = loan.end(w_view)
  w_old:u64 = int.cast(w_old8) {"mode":"wrap"}
  w_clear:u64 = bit.and(w_old,w_invmask)
  w_combined:u64 = bit.or(w_clear,w_piece)
  w_new8:u8 = int.cast(w_combined) {"mode":"wrap"}
  _ = buffer.store(w_input,w_addr,w_new8)
  w_next:u64 = int.add.wrap(w_i,w_n)
  jump loop(w_input,w_size,w_value,w_end,w_width,w_quirks,w_next)
'''
UNPACK='''block walk(l_input:readbuf,l_output:mutbuf,l_size:u64,l_end:u64,l_width:u64,l_quirks:u64,l_i:u64,l_acc:u64)
  l_more:bool = compare.lt(l_i,l_width)
  branch l_more take(l_input,l_output,l_size,l_end,l_width,l_quirks,l_i,l_acc) store_begin(l_output,l_acc)
block take(t_input:readbuf,t_output:mutbuf,t_size:u64,t_end:u64,t_width:u64,t_quirks:u64,t_i:u64,t_acc:u64)
  t_zero:u64 = const() {"value":0}
  t_one:u64 = const() {"value":1}
  t_three:u64 = const() {"value":3}
  t_seven:u64 = const() {"value":7}
  t_eight:u64 = const() {"value":8}
  t_logical:u64 = int.add.wrap(t_end,t_i)
  t_box:u64 = int.shr.checked(t_logical,t_three)
  t_addr0:u64 = call(t_box,t_size,t_quirks) {"function":"box_addr"}
  t_off:u64 = bit.and(t_logical,t_seven)
  t_room:u64 = int.sub.wrap(t_eight,t_off)
  t_rem:u64 = int.sub.wrap(t_width,t_i)
  t_short:bool = compare.lt(t_rem,t_room)
  t_n:u64 = select(t_short,t_rem,t_room)
  t_top:u64 = int.shl.checked(t_one,t_n)
  t_mask:u64 = int.sub.wrap(t_top,t_one)
  t_addr:usize = int.cast(t_addr0) {"mode":"wrap"}
  t_byte8:u8 = buffer.load(t_input,t_addr)
  t_phys:u64 = int.cast(t_byte8) {"mode":"wrap"}
  t_rev:u64 = call(t_phys) {"function":"reverse8"}
  t_flag:u64 = bit.and(t_quirks,t_one)
  t_reverse:bool = compare.ne(t_flag,t_zero)
  t_byte:u64 = select(t_reverse,t_rev,t_phys)
  t_shift:u64 = int.shr.checked(t_byte,t_off)
  t_extract:u64 = bit.and(t_shift,t_mask)
  t_pos:u64 = int.shl.checked(t_extract,t_i)
  t_nextacc:u64 = bit.or(t_acc,t_pos)
  t_next:u64 = int.add.wrap(t_i,t_n)
  jump walk(t_input,t_output,t_size,t_end,t_width,t_quirks,t_next,t_nextacc)
'''
REV='''fn reverse8(a:u64) -> (u64) effects(trap) entry(start)
block start(a:u64)
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  four:u64 = const() {"value":4}
  m1:u64 = const() {"value":85}
  m2:u64 = const() {"value":51}
  m3:u64 = const() {"value":15}
  x1:u64 = int.shr.checked(a,one)
  a1:u64 = bit.and(x1,m1)
  b1:u64 = bit.and(a,m1)
  y1:u64 = int.shl.checked(b1,one)
  v1:u64 = bit.or(a1,y1)
  x2:u64 = int.shr.checked(v1,two)
  a2:u64 = bit.and(x2,m2)
  b2:u64 = bit.and(v1,m2)
  y2:u64 = int.shl.checked(b2,two)
  v2:u64 = bit.or(a2,y2)
  x3:u64 = int.shr.checked(v2,four)
  a3:u64 = bit.and(x3,m3)
  b3:u64 = bit.and(v2,m3)
  y3:u64 = int.shl.checked(b3,four)
  v3:u64 = bit.or(a3,y3)
  ret(v3)
end
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_packing_u64_stack_alt_v1.hepta').read_text();assert sha(s.encode())=='82902623885747bd4e86443c8a9c7f9e982c4b781d62d41bd037448bf07364eb';p0=s.index('block loop(');p1=s.index('block error(',p0);s=s[:p0]+PACK+s[p1:];u0=s.index('block walk(');u1=s.index('block store_begin(',u0);s=s[:u0]+UNPACK+s[u1:];i=s.index('fn physical_bit(');s=s[:i]+REV;path=R/'src/linux_packing_u64_byte_segments_v1.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
