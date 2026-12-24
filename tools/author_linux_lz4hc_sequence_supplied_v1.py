#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One bounded LZ4HC sequence encoding of anonymous supplied literals and numerical distance/length."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_lz4hc_sequence_supplied_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_lz4hc_sequence_supplied_v1)
fn native_linux_lz4hc_sequence_supplied_v1(input:readbuf,output:mutbuf,lengths:u64,meta:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf,lengths:u64,meta:u64)
  s_zero:u64 = const() {"value":0}
  s_one:u64 = const() {"value":1}
  s_four:u64 = const() {"value":4}
  s_16:u64 = const() {"value":16}
  s_32:u64 = const() {"value":32}
  s_mask:u64 = const() {"value":4294967295}
  s_mask16:u64 = const() {"value":65535}
  s_lmax:u64 = const() {"value":1024}
  s_mmax:u64 = const() {"value":4096}
  s_inputn:usize = const() {"value":1032}
  s_outn:usize = const() {"value":2048}
  s_maxlimit:u64 = const() {"value":2048}
  s_inlen:usize = buffer.len(input)
  s_outlen:usize = buffer.len(output)
  s_iok:bool = compare.eq(s_inlen,s_inputn)
  s_ook:bool = compare.eq(s_outlen,s_outn)
  lit:u64 = bit.and(lengths,s_mask)
  ml:u64 = int.shr.checked(lengths,s_32)
  dist:u64 = bit.and(meta,s_mask16)
  s_mid:u64 = int.shr.checked(meta,s_16)
  lim:u64 = bit.and(s_mid,s_mask16)
  flag:u64 = int.shr.checked(meta,s_32)
  s_lok:bool = compare.le(lit,s_lmax)
  s_mlo:bool = compare.ge(ml,s_four)
  s_mhi:bool = compare.le(ml,s_mmax)
  s_dok:bool = compare.ne(dist,s_zero)
  s_limok:bool = compare.le(lim,s_maxlimit)
  s_fok:bool = compare.le(flag,s_one)
  s_buf:bool = bool.and(s_iok,s_ook)
  s_match:bool = bool.and(s_mlo,s_mhi)
  s_v1:bool = bool.and(s_lok,s_match)
  s_v2:bool = bool.and(s_dok,s_limok)
  s_v3:bool = bool.and(s_v1,s_v2)
  s_v4:bool = bool.and(s_v3,s_fok)
  s_ok:bool = bool.and(s_buf,s_v4)
  branch s_ok first(input,output,lit,ml,dist,lim,flag) invalid()
block first(fi:readbuf,fo:mutbuf,fl:u64,fm:u64,fd:u64,fli:u64,ff:u64)
  f_eight:u64 = const() {"value":8}
  f_nine:u64 = const() {"value":9}
  f_zero:u64 = const() {"value":0}
  f_shift:u64 = int.shr.checked(fl,f_eight)
  f_sum:u64 = int.add.wrap(fl,f_shift)
  f_need:u64 = int.add.wrap(f_sum,f_nine)
  f_over:bool = compare.gt(f_need,fli)
  f_limited:bool = compare.ne(ff,f_zero)
  f_fail:bool = bool.and(f_over,f_limited)
  branch f_fail first_fail() token(fi,fo,fl,fm,fd,fli,ff)
block first_fail()
  f_err:u64 = const() {"value":257}
  ret(f_err)
block token(ti:readbuf,to:mutbuf,tl:u64,tm:u64,td:u64,tli:u64,tf:u64)
  t_15:u64 = const() {"value":15}
  t_four:u64 = const() {"value":4}
  t_one:u64 = const() {"value":1}
  t_zero:usize = const() {"value":0}
  t_ext:bool = compare.ge(tl,t_15)
  t_nib:u64 = select(t_ext,t_15,tl)
  t_token:u64 = int.shl.checked(t_nib,t_four)
  t_byte:u8 = int.cast(t_token) {"mode":"wrap"}
  _ = buffer.store(to,t_zero,t_byte)
  t_remaining:u64 = int.sub.wrap(tl,t_15)
  branch t_ext lit_ext(ti,to,tl,tm,td,tli,tf,t_token,t_remaining,t_one) copy_init(ti,to,tl,tm,td,tli,tf,t_token,t_one)
block lit_ext(ei:readbuf,eo:mutbuf,el:u64,em:u64,ed:u64,eli:u64,ef:u64,et:u64,er:u64,ep:u64)
  e_255:u64 = const() {"value":255}
  e_one:u64 = const() {"value":1}
  e_more:bool = compare.ge(er,e_255)
  e_val:u64 = select(e_more,e_255,er)
  e_byte:u8 = int.cast(e_val) {"mode":"wrap"}
  e_index:usize = int.cast(ep) {"mode":"wrap"}
  _ = buffer.store(eo,e_index,e_byte)
  e_next:u64 = int.add.wrap(ep,e_one)
  e_remaining:u64 = int.sub.wrap(er,e_255)
  branch e_more lit_ext(ei,eo,el,em,ed,eli,ef,et,e_remaining,e_next) copy_init(ei,eo,el,em,ed,eli,ef,et,e_next)
block copy_init(ci:readbuf,co:mutbuf,cl:u64,cm:u64,cd:u64,cli:u64,cf:u64,ct:u64,cp:u64)
  c_7:u64 = const() {"value":7}
  c_8:u64 = const() {"value":8}
  c_0:u64 = const() {"value":0}
  c_mask:u64 = const() {"value":18446744073709551608}
  c_sum:u64 = int.add.wrap(cl,c_7)
  c_round:u64 = bit.and(c_sum,c_mask)
  c_empty:bool = compare.eq(cl,c_0)
  c_copy:u64 = select(c_empty,c_8,c_round)
  jump copy_loop(ci,co,cl,cm,cd,cli,cf,ct,cp,c_copy,c_0)
block copy_loop(wi:readbuf,wo:mutbuf,wl:u64,wm:u64,wd:u64,wli:u64,wf:u64,wt:u64,wp:u64,wn:u64,wj:u64)
  w_one:u64 = const() {"value":1}
  w_read:usize = int.cast(wj) {"mode":"wrap"}
  w_b:u8 = buffer.load(wi,w_read)
  w_addr:u64 = int.add.wrap(wp,wj)
  w_write:usize = int.cast(w_addr) {"mode":"wrap"}
  _ = buffer.store(wo,w_write,w_b)
  w_next:u64 = int.add.wrap(wj,w_one)
  w_more:bool = compare.lt(w_next,wn)
  branch w_more copy_loop(wi,wo,wl,wm,wd,wli,wf,wt,wp,wn,w_next) offset(wo,wl,wm,wd,wli,wf,wt,wp)
block offset(oo:mutbuf,ol:u64,om:u64,od:u64,oli:u64,of:u64,ot:u64,op:u64)
  o_one:u64 = const() {"value":1}
  o_two:u64 = const() {"value":2}
  o_eight:u64 = const() {"value":8}
  o_four:u64 = const() {"value":4}
  o_six:u64 = const() {"value":6}
  o_zero:u64 = const() {"value":0}
  o_p:u64 = int.add.wrap(op,ol)
  o_q:u64 = int.add.wrap(o_p,o_one)
  o_a:usize = int.cast(o_p) {"mode":"wrap"}
  o_b:usize = int.cast(o_q) {"mode":"wrap"}
  o_low:u8 = int.cast(od) {"mode":"wrap"}
  o_dh:u64 = int.shr.checked(od,o_eight)
  o_high:u8 = int.cast(o_dh) {"mode":"wrap"}
  _ = buffer.store(oo,o_a,o_low)
  _ = buffer.store(oo,o_b,o_high)
  o_cursor:u64 = int.add.wrap(o_p,o_two)
  o_excess:u64 = int.sub.wrap(om,o_four)
  o_shift:u64 = int.shr.checked(o_excess,o_eight)
  o_chk:u64 = int.add.wrap(o_cursor,o_shift)
  o_need:u64 = int.add.wrap(o_chk,o_six)
  o_over:bool = compare.gt(o_need,oli)
  o_limited:bool = compare.ne(of,o_zero)
  o_fail:bool = bool.and(o_over,o_limited)
  branch o_fail second_fail(o_cursor) match_token(oo,om,ot,o_excess,o_cursor)
block second_fail(sp:u64)
  sf_eight:u64 = const() {"value":8}
  sf_one:u64 = const() {"value":1}
  sf_shift:u64 = int.shl.checked(sp,sf_eight)
  sf_result:u64 = bit.or(sf_shift,sf_one)
  ret(sf_result)
block match_token(mo:mutbuf,mm:u64,mt:u64,mx:u64,mp:u64)
  m_15:u64 = const() {"value":15}
  m_zero:usize = const() {"value":0}
  m_ext:bool = compare.ge(mx,m_15)
  m_nib:u64 = select(m_ext,m_15,mx)
  m_total:u64 = int.add.wrap(mt,m_nib)
  m_byte:u8 = int.cast(m_total) {"mode":"wrap"}
  _ = buffer.store(mo,m_zero,m_byte)
  m_rem:u64 = int.sub.wrap(mx,m_15)
  branch m_ext match_ext(mo,mm,m_rem,mp) done(mm,mp)
block match_ext(xo:mutbuf,xm:u64,xr:u64,xp:u64)
  x_255:u64 = const() {"value":255}
  x_one:u64 = const() {"value":1}
  x_more:bool = compare.ge(xr,x_255)
  x_val:u64 = select(x_more,x_255,xr)
  x_byte:u8 = int.cast(x_val) {"mode":"wrap"}
  x_index:usize = int.cast(xp) {"mode":"wrap"}
  _ = buffer.store(xo,x_index,x_byte)
  x_next:u64 = int.add.wrap(xp,x_one)
  x_rem:u64 = int.sub.wrap(xr,x_255)
  branch x_more match_ext(xo,xm,x_rem,x_next) done(xm,x_next)
block done(dm:u64,dp:u64)
  d_eight:u64 = const() {"value":8}
  d_24:u64 = const() {"value":24}
  d_cursor:u64 = int.shl.checked(dp,d_eight)
  d_len:u64 = int.shl.checked(dm,d_24)
  d_result:u64 = bit.or(d_cursor,d_len)
  ret(d_result)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
