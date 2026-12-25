#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inline exact anonymous scalar digit map into scanning block to eliminate one frame."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
INLINE='''  r_c32:u64 = const() {"value":32}
  r_c97:u64 = const() {"value":97}
  r_c25:u64 = const() {"value":25}
  r_c26:u64 = const() {"value":26}
  r_zero:u64 = const() {"value":0}
  r_folded:u64 = bit.or(r_val,r_c32)
  r_off:u64 = int.sub.wrap(r_folded,r_c97)
  r_letter:bool = compare.le(r_off,r_c25)
  r_lbit:u64 = bit.and(r_val,r_c32)
  r_lower:bool = compare.ne(r_lbit,r_zero)
  r_extra:u64 = select(r_lower,r_c26,r_zero)
  r_lresult:u64 = int.add.wrap(r_off,r_extra)
  r_48:u64 = const() {"value":48}
  r_9:u64 = const() {"value":9}
  r_52:u64 = const() {"value":52}
  r_numoff:u64 = int.sub.wrap(r_val,r_48)
  r_num:bool = compare.le(r_numoff,r_9)
  r_nresult:u64 = int.add.wrap(r_numoff,r_52)
  r_one:u64 = const() {"value":1}
  r_plus:u64 = const() {"value":43}
  r_dash:u64 = const() {"value":45}
  r_slash:u64 = const() {"value":47}
  r_under:u64 = const() {"value":95}
  r_comma:u64 = const() {"value":44}
  r_62:u64 = const() {"value":62}
  r_63s:u64 = const() {"value":63}
  r_bad:u64 = const() {"value":64}
  r_url:bool = compare.eq(r_variant,r_one)
  r_imap:bool = compare.eq(r_variant,r_two)
  r_c62:u64 = select(r_url,r_dash,r_plus)
  r_c63a:u64 = select(r_url,r_under,r_slash)
  r_c63:u64 = select(r_imap,r_comma,r_c63a)
  r_ok62:bool = compare.eq(r_val,r_c62)
  r_ok63:bool = compare.eq(r_val,r_c63)
  r_x:u64 = select(r_ok63,r_63s,r_bad)
  r_sresult:u64 = select(r_ok62,r_62,r_x)
  r_nor:u64 = select(r_num,r_nresult,r_sresult)
  r_digit:u64 = select(r_letter,r_lresult,r_nor)
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_base64_decode_stream_v4.hepta').read_text();assert sha(s.encode())=='cd4b50f3ac4f84e5fa2d45f1c9d686c218eef6c3e602e802d530dd969addaf25';needle='  r_digit:u64 = call(r_val,r_variant) {"function":"base64_read_digit"}\n';assert s.count(needle)==1;s=s.replace(needle,INLINE);start=s.index('fn base64_read_digit(');s=s[:start];path=R/'src/linux_base64_decode_stream_v5.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
