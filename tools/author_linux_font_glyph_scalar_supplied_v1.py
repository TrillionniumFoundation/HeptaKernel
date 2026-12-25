#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Four original raw unsigned glyph geometry helpers, never actual allocations or display."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_font_glyph_scalar_supplied_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_font_glyph_pitch_supplied_v1,native_linux_font_glyph_size_supplied_v1,native_linux_font_glyph_bit_pitch_supplied_v1,native_linux_font_glyph_pos_supplied_v1)
fn native_linux_font_glyph_pitch_supplied_v1(width:u64) -> (u64) effects(trap) entry(start)
block start(width:u64)
  p_max:u64 = const() {"value":4294967295}
  p_7:u32 = const() {"value":7}
  p_3:u32 = const() {"value":3}
  p_ok:bool = compare.le(width,p_max)
  p_w:u32 = int.cast(width) {"mode":"wrap"}
  p_add:u32 = int.add.wrap(p_w,p_7)
  p_result:u32 = int.shr.checked(p_add,p_3)
  p_out:u64 = int.cast(p_result) {"mode":"wrap"}
  p_bad:u64 = const() {"value":9223372036854775808}
  p_final:u64 = select(p_ok,p_out,p_bad)
  ret(p_final)
end
fn native_linux_font_glyph_size_supplied_v1(width:u64,height:u64) -> (u64) effects(trap) entry(start)
block start(width:u64,height:u64)
  s_max:u64 = const() {"value":4294967295}
  s_7:u32 = const() {"value":7}
  s_3:u32 = const() {"value":3}
  s_wok:bool = compare.le(width,s_max)
  s_hok:bool = compare.le(height,s_max)
  s_ok:bool = bool.and(s_wok,s_hok)
  s_w:u32 = int.cast(width) {"mode":"wrap"}
  s_h:u32 = int.cast(height) {"mode":"wrap"}
  s_add:u32 = int.add.wrap(s_w,s_7)
  s_pitch:u32 = int.shr.checked(s_add,s_3)
  s_result:u32 = int.mul.wrap(s_pitch,s_h)
  s_out:u64 = int.cast(s_result) {"mode":"wrap"}
  s_bad:u64 = const() {"value":9223372036854775808}
  s_final:u64 = select(s_ok,s_out,s_bad)
  ret(s_final)
end
fn native_linux_font_glyph_bit_pitch_supplied_v1(width:u64) -> (u64) effects(trap) entry(start)
block start(width:u64)
  b_max:u64 = const() {"value":4294967295}
  b_7:u32 = const() {"value":7}
  b_mask:u32 = const() {"value":4294967288}
  b_ok:bool = compare.le(width,b_max)
  b_w:u32 = int.cast(width) {"mode":"wrap"}
  b_add:u32 = int.add.wrap(b_w,b_7)
  b_result:u32 = bit.and(b_add,b_mask)
  b_out:u64 = int.cast(b_result) {"mode":"wrap"}
  b_bad:u64 = const() {"value":9223372036854775808}
  b_final:u64 = select(b_ok,b_out,b_bad)
  ret(b_final)
end
fn native_linux_font_glyph_pos_supplied_v1(x:u64,y:u64,pitch:u64) -> (u64) effects(trap) entry(start)
block start(x:u64,y:u64,pitch:u64)
  q_max:u64 = const() {"value":4294967295}
  q_3:u32 = const() {"value":3}
  q_7:u32 = const() {"value":7}
  q_128:u32 = const() {"value":128}
  q_32:u64 = const() {"value":32}
  q_xok:bool = compare.le(x,q_max)
  q_yok:bool = compare.le(y,q_max)
  q_pok:bool = compare.le(pitch,q_max)
  q_xy:bool = bool.and(q_xok,q_yok)
  q_ok:bool = bool.and(q_xy,q_pok)
  q_x:u32 = int.cast(x) {"mode":"wrap"}
  q_y:u32 = int.cast(y) {"mode":"wrap"}
  q_p:u32 = int.cast(pitch) {"mode":"wrap"}
  q_row:u32 = int.mul.wrap(q_y,q_p)
  q_off:u32 = int.add.wrap(q_row,q_x)
  q_bit:u32 = bit.and(q_off,q_7)
  q_mask:u32 = int.shr.checked(q_128,q_bit)
  q_byte:u32 = int.shr.checked(q_off,q_3)
  q_wmask:u64 = int.cast(q_mask) {"mode":"wrap"}
  q_wbyte:u64 = int.cast(q_byte) {"mode":"wrap"}
  q_hi:u64 = int.shl.checked(q_wmask,q_32)
  q_result:u64 = bit.or(q_hi,q_wbyte)
  q_bad:u64 = const() {"value":9223372036854775808}
  q_final:u64 = select(q_ok,q_result,q_bad)
  ret(q_final)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
