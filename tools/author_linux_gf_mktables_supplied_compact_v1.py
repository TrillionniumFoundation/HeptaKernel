#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Original fixed compile-time finite-field arithmetic and six anonymous numeric table shapes."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_gf_mktables_supplied_compact_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_gfmul_supplied_v1,native_linux_gfpow_supplied_v1,native_linux_gf_table_row_supplied_v1)
fn native_linux_gfmul_supplied_v1(a:u64,b:u64) -> (u64) effects(trap) entry(start)
block start(a:u64,b:u64)
  m_max:u64 = const() {"value":255}
  m_ok1:bool = compare.le(a,m_max)
  m_ok2:bool = compare.le(b,m_max)
  m_ok:bool = bool.and(m_ok1,m_ok2)
  branch m_ok run(a,b) invalid()
block run(a0:u64,b0:u64)
  m_result:u64 = call(a0,b0) {"function":"mul"}
  ret(m_result)
block invalid()
  m_bad:u64 = const() {"value":9223372036854775808}
  ret(m_bad)
end
fn native_linux_gfpow_supplied_v1(a:u64,b:i64) -> (u64) effects(trap) entry(start)
block start(a:u64,b:i64)
  p_max:u64 = const() {"value":255}
  p_lo:i64 = const() {"value":-2147483648}
  p_hi:i64 = const() {"value":2147483647}
  p_aok:bool = compare.le(a,p_max)
  p_low:bool = compare.le(p_lo,b)
  p_high:bool = compare.le(b,p_hi)
  p_bok:bool = bool.and(p_low,p_high)
  p_ok:bool = bool.and(p_aok,p_bok)
  branch p_ok norm(a,b) invalid()
block norm(na:u64,nb:i64)
  p_255:i64 = const() {"value":255}
  p_0:i64 = const() {"value":0}
  p_q:i64 = int.div.checked(nb,p_255)
  p_back:i64 = int.mul.wrap(p_q,p_255)
  p_mod:i64 = int.sub.wrap(nb,p_back)
  p_neg:bool = compare.lt(p_mod,p_0)
  p_plus:i64 = int.add.wrap(p_mod,p_255)
  p_exp:i64 = select(p_neg,p_plus,p_mod)
  p_u:u64 = int.cast(p_exp) {"mode":"wrap"}
  p_result:u64 = call(na,p_u) {"function":"power"}
  ret(p_result)
block invalid()
  p_bad:u64 = const() {"value":9223372036854775808}
  ret(p_bad)
end
fn native_linux_gf_table_row_supplied_v1(out:mutbuf,a:u64,mode:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,a:u64,mode:u64)
  t_max:u64 = const() {"value":255}
  t_256:u64 = const() {"value":256}
  t_32:u64 = const() {"value":32}
  t_5:u64 = const() {"value":5}
  t_1:u64 = const() {"value":1}
  t_zero:u64 = const() {"value":0}
  t_mode:bool = compare.le(mode,t_5)
  t_aok:bool = compare.le(a,t_max)
  t_row:bool = compare.le(mode,t_1)
  t_azero:bool = compare.eq(a,t_zero)
  t_v1:bool = select(t_row,t_aok,t_azero)
  t_v2:bool = bool.and(t_v1,t_mode)
  t_vector:bool = compare.eq(mode,t_1)
  t_n:u64 = select(t_vector,t_32,t_256)
  t_len0:usize = buffer.len(out)
  t_len:u64 = int.cast(t_len0) {"mode":"wrap"}
  t_lok:bool = compare.eq(t_n,t_len)
  t_ok:bool = bool.and(t_v2,t_lok)
  branch t_ok choose(out,a,mode,t_n) invalid()
block choose(co:mutbuf,ca:u64,cm:u64,cn:u64)
  c_zero:u64 = const() {"value":0}
  c_one:u64 = const() {"value":1}
  c_row:bool = compare.le(cm,c_one)
  branch c_row row(co,ca,cm,cn,c_zero) special(co,cm,c_zero,c_one)
block row(ro:mutbuf,ra:u64,rm:u64,rn:u64,ri:u64)
  r_zero:u64 = const() {"value":0}
  r_one:u64 = const() {"value":1}
  r_16:u64 = const() {"value":16}
  r_4:u64 = const() {"value":4}
  r_normal:bool = compare.eq(rm,r_zero)
  r_low:bool = compare.lt(ri,r_16)
  r_plain:bool = bool.or(r_normal,r_low)
  r_sub:u64 = int.sub.wrap(ri,r_16)
  r_high:u64 = int.shl.checked(r_sub,r_4)
  r_arg:u64 = select(r_plain,ri,r_high)
  r_value:u64 = call(ra,r_arg) {"function":"mul"}
  r_byte:u8 = int.cast(r_value) {"mode":"wrap"}
  r_idx:usize = int.cast(ri) {"mode":"wrap"}
  _ = buffer.store(ro,r_idx,r_byte)
  r_next:u64 = int.add.wrap(ri,r_one)
  r_more:bool = compare.lt(r_next,rn)
  branch r_more row(ro,ra,rm,rn,r_next) done(rn)
block special(so:mutbuf,sm:u64,si:u64,sv:u64)
  s3:u64 = const() {"value":3}
  s_direct:bool = compare.le(sm,s3)
  branch s_direct direct(so,sm,si,sv) inverse(so,sm,si,sv)
block direct(do:mutbuf,dm:u64,di:u64,dv:u64)
  d3:u64 = const() {"value":3}
  dlog:bool = compare.eq(dm,d3)
  d_idx:u64 = select(dlog,dv,di)
  d_val:u64 = select(dlog,di,dv)
  jump write(do,dm,di,dv,d_idx,d_val)
block inverse(io:mutbuf,im:u64,ii:u64,iv:u64)
  i4:u64 = const() {"value":4}
  i1:u64 = const() {"value":1}
  i254:u64 = const() {"value":254}
  i_inv:bool = compare.eq(im,i4)
  i_exi:u64 = bit.xor(iv,i1)
  i_arg:u64 = select(i_inv,ii,i_exi)
  i_val:u64 = call(i_arg,i254) {"function":"power"}
  jump write(io,im,ii,iv,ii,i_val)
block write(wo:mutbuf,wm:u64,wi:u64,wv:u64,wx:u64,ww:u64)
  w0:u64 = const() {"value":0}
  w1:u64 = const() {"value":1}
  w2:u64 = const() {"value":2}
  w256:u64 = const() {"value":256}
  w_byte:u8 = int.cast(ww) {"mode":"wrap"}
  w_index:usize = int.cast(wx) {"mode":"wrap"}
  _ = buffer.store(wo,w_index,w_byte)
  w_next:u64 = int.add.wrap(wi,w1)
  w_exp:u64 = call(wv,w2) {"function":"mul"}
  w_reset:bool = compare.eq(w_exp,w1)
  w_val:u64 = select(w_reset,w0,w_exp)
  w_more:bool = compare.lt(w_next,w256)
  branch w_more special(wo,wm,w_next,w_val) done(w256)
block done(n:u64)
  ret(n)
block invalid()
  t_bad:u64 = const() {"value":9223372036854775808}
  ret(t_bad)
end
fn mul(a:u64,b:u64) -> (u64) effects(trap) entry(start)
block start(a:u64,b:u64)
  g_zero:u64 = const() {"value":0}
  jump loop(a,b,g_zero)
block loop(ga:u64,gb:u64,gv:u64)
  g0:u64 = const() {"value":0}
  g1:u64 = const() {"value":1}
  g128:u64 = const() {"value":128}
  g255:u64 = const() {"value":255}
  g29:u64 = const() {"value":29}
  g_bit:u64 = bit.and(gb,g1)
  g_yes:bool = compare.ne(g_bit,g0)
  g_x:u64 = bit.xor(gv,ga)
  g_v:u64 = select(g_yes,g_x,gv)
  g_top:u64 = bit.and(ga,g128)
  g_carry:bool = compare.ne(g_top,g0)
  g_poly:u64 = select(g_carry,g29,g0)
  g_shift:u64 = int.shl.checked(ga,g1)
  g_ax:u64 = bit.xor(g_shift,g_poly)
  g_an:u64 = bit.and(g_ax,g255)
  g_bn:u64 = int.shr.checked(gb,g1)
  g_more:bool = compare.ne(g_bn,g0)
  branch g_more loop(g_an,g_bn,g_v) done(g_v)
block done(result:u64)
  ret(result)
end
fn power(a:u64,b:u64) -> (u64) effects(trap) entry(start)
block start(a:u64,b:u64)
  pw_1:u64 = const() {"value":1}
  jump loop(a,b,pw_1)
block loop(pa:u64,pb:u64,pv:u64)
  pw_one:u64 = const() {"value":1}
  pw_zero:u64 = const() {"value":0}
  pw_bit:u64 = bit.and(pb,pw_one)
  pw_hit:bool = compare.ne(pw_bit,pw_zero)
  pw_m:u64 = call(pv,pa) {"function":"mul"}
  pw_v:u64 = select(pw_hit,pw_m,pv)
  pw_a:u64 = call(pa,pa) {"function":"mul"}
  pw_b:u64 = int.shr.checked(pb,pw_one)
  pw_more:bool = compare.ne(pw_b,pw_zero)
  branch pw_more loop(pw_a,pw_b,pw_v) done(pw_v)
block done(r:u64)
  ret(r)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
