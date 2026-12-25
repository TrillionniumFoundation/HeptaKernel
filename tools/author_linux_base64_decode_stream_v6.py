#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compute variant-specific two special anonymous characters once in sibling preflight."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def rep(s,a,b):assert s.count(a)==1,(a,s.count(a));return s.replace(a,b)
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_base64_decode_stream_v4.hepta').read_text();assert sha(s.encode())=='cd4b50f3ac4f84e5fa2d45f1c9d686c218eef6c3e602e802d530dd969addaf25'
 old='''  p_four:u64 = const() {"value":4}
  p_pad:bool = compare.ne(p_padding,p_zero)
  p_padbit:u64 = select(p_pad,p_two,p_zero)
  p_vbits:u64 = int.shl.checked(p_variant,p_two)
  p_nbits:u64 = int.shl.checked(p_n,p_four)
  p_lo:u64 = bit.or(p_padbit,p_vbits)
  p_ctrl:u64 = bit.or(p_nbits,p_lo)'''
 new='''  p_one:u64 = const() {"value":1}
  p_10:u64 = const() {"value":10}
  p_18:u64 = const() {"value":18}
  p_plus:u64 = const() {"value":43}
  p_dash:u64 = const() {"value":45}
  p_slash:u64 = const() {"value":47}
  p_under:u64 = const() {"value":95}
  p_comma:u64 = const() {"value":44}
  p_url:bool = compare.eq(p_variant,p_one)
  p_imap:bool = compare.eq(p_variant,p_two)
  p_62:u64 = select(p_url,p_dash,p_plus)
  p_63a:u64 = select(p_url,p_under,p_slash)
  p_63:u64 = select(p_imap,p_comma,p_63a)
  p_pad:bool = compare.ne(p_padding,p_zero)
  p_padbit:u64 = select(p_pad,p_two,p_zero)
  p_lo62:u64 = int.shl.checked(p_62,p_two)
  p_lo63:u64 = int.shl.checked(p_63,p_10)
  p_special:u64 = bit.or(p_lo62,p_lo63)
  p_nbits:u64 = int.shl.checked(p_n,p_18)
  p_lo:u64 = bit.or(p_padbit,p_special)
  p_ctrl:u64 = bit.or(p_nbits,p_lo)'''
 s=rep(s,old,new);s=rep(s,'l_four:u64 = const() {"value":4}\n  l_n:u64 = int.shr.checked(l_ctrl,l_four)','l_high:u64 = const() {"value":18}\n  l_n:u64 = int.shr.checked(l_ctrl,l_high)');s=rep(s,'  r_two:u64 = const() {"value":2}\n  r_three:u64 = const() {"value":3}\n  r_v0:u64 = int.shr.checked(r_ctrl,r_two)\n  r_variant:u64 = bit.and(r_v0,r_three)\n','');s=rep(s,'call(r_val,r_variant) {"function":"base64_read_digit"}','call(r_val,r_ctrl) {"function":"base64_read_digit"}');s=rep(s,'four:u64 = const() {"value":4}\n  c24:','high:u64 = const() {"value":18}\n  c24:');s=rep(s,'n:u64 = int.shr.checked(ctrl,four)','n:u64 = int.shr.checked(ctrl,high)')
 start=s.index('fn base64_read_digit(');d=s[start:].replace('variant','ctrl');d=rep(d,'effects() entry(start)','effects(trap) entry(start)');at=d.index('  s_one:u64');end=d.index('  s_ok62:bool=',at) if '  s_ok62:bool=' in d else d.index('  s_ok62:bool =',at);d=d[:at]+'''  s_two:u64 = const() {"value":2}
  s_ten:u64 = const() {"value":10}
  s_mask:u64 = const() {"value":255}
  s_62:u64 = const() {"value":62}
  s_63:u64 = const() {"value":63}
  s_bad:u64 = const() {"value":64}
  s_62a:u64 = int.shr.checked(s_ctrl,s_two)
  s_63a:u64 = int.shr.checked(s_ctrl,s_ten)
  s_c62:u64 = bit.and(s_62a,s_mask)
  s_c63:u64 = bit.and(s_63a,s_mask)
'''+d[end:];s=s[:start]+d;path=R/'src/linux_base64_decode_stream_v6.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
