#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Original fixed compile-time finite-field arithmetic and six anonymous numeric table shapes."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_gf_mktables_supplied_v1.hepta'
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
  t_aux:bool = bool.or(t_row,t_azero)
  t_v1:bool = bool.and(t_aok,t_aux)
  t_v2:bool = bool.and(t_v1,t_mode)
  t_vector:bool = compare.eq(mode,t_1)
  t_n:u64 = select(t_vector,t_32,t_256)
  t_len0:usize = buffer.len(out)
  t_len:u64 = int.cast(t_len0) {"mode":"wrap"}
  t_lok:bool = compare.eq(t_n,t_len)
  t_ok:bool = bool.and(t_v2,t_lok)
  branch t_ok loop(out,a,mode,t_n,t_zero) invalid()
block loop(lo:mutbuf,la:u64,lm:u64,ln:u64,li:u64)
  t_one2:u64 = const() {"value":1}
  t_val:u64 = call(la,li,lm) {"function":"entry_value"}
  t_byte:u8 = int.cast(t_val) {"mode":"wrap"}
  t_index:usize = int.cast(li) {"mode":"wrap"}
  _ = buffer.store(lo,t_index,t_byte)
  t_next:u64 = int.add.wrap(li,t_one2)
  t_more:bool = compare.lt(t_next,ln)
  branch t_more loop(lo,la,lm,ln,t_next) done(ln)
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
  pw_0:u64 = const() {"value":0}
  pw_empty:bool = compare.eq(b,pw_0)
  branch pw_empty done(pw_1) loop(a,b,pw_1)
block loop(pa:u64,pb:u64,pv:u64)
  pw_one:u64 = const() {"value":1}
  pw_zero:u64 = const() {"value":0}
  pw_bit:u64 = bit.and(pb,pw_one)
  pw_hit:bool = compare.ne(pw_bit,pw_zero)
  branch pw_hit accum(pa,pb,pv) square(pa,pb,pv)
block accum(aa:u64,ab:u64,av:u64)
  pw_new:u64 = call(av,aa) {"function":"mul"}
  jump square(aa,ab,pw_new)
block square(sa:u64,sb:u64,sv:u64)
  pw_sone:u64 = const() {"value":1}
  pw_szero:u64 = const() {"value":0}
  pw_a:u64 = call(sa,sa) {"function":"mul"}
  pw_b:u64 = int.shr.checked(sb,pw_sone)
  pw_more:bool = compare.ne(pw_b,pw_szero)
  branch pw_more loop(pw_a,pw_b,sv) done(sv)
block done(r:u64)
  ret(r)
end
fn exponent(i:u64) -> (u64) effects(trap) entry(start)
block start(i:u64)
  ex255:u64 = const() {"value":255}
  ex2:u64 = const() {"value":2}
  ex0:u64 = const() {"value":0}
  ex_last:bool = compare.eq(i,ex255)
  ex_pow:u64 = call(ex2,i) {"function":"power"}
  ex_out:u64 = select(ex_last,ex0,ex_pow)
  ret(ex_out)
end
fn log_value(i:u64) -> (u64) effects(trap) entry(start)
block start(i:u64)
  lg0:u64 = const() {"value":0}
  lg1:u64 = const() {"value":1}
  lg255:u64 = const() {"value":255}
  lg_empty:bool = compare.eq(i,lg0)
  branch lg_empty done(lg255) loop(i,lg0,lg1)
block loop(li:u64,le:u64,lv:u64)
  lg_hit:bool = compare.eq(li,lv)
  branch lg_hit done(le) next(li,le,lv)
block next(ni:u64,ne:u64,nv:u64)
  lg2:u64 = const() {"value":2}
  lg_one:u64 = const() {"value":1}
  lg_limit:u64 = const() {"value":255}
  lg_nv:u64 = call(nv,lg2) {"function":"mul"}
  lg_ne:u64 = int.add.wrap(ne,lg_one)
  lg_more:bool = compare.lt(lg_ne,lg_limit)
  branch lg_more loop(ni,lg_ne,lg_nv) done(lg_limit)
block done(r:u64)
  ret(r)
end
fn entry_value(a:u64,i:u64,mode:u64) -> (u64) effects(trap) entry(start)
block start(a:u64,i:u64,mode:u64)
  ev_1:u64 = const() {"value":1}
  ev_row:bool = compare.le(mode,ev_1)
  branch ev_row row(a,i,mode) auxiliary(i,mode)
block row(ra:u64,ri:u64,rm:u64)
  er0:u64 = const() {"value":0}
  er16:u64 = const() {"value":16}
  er4:u64 = const() {"value":4}
  er_normal:bool = compare.eq(rm,er0)
  er_low:bool = compare.lt(ri,er16)
  er_plain:bool = bool.or(er_normal,er_low)
  er_sub:u64 = int.sub.wrap(ri,er16)
  er_up:u64 = int.shl.checked(er_sub,er4)
  er_val:u64 = select(er_plain,ri,er_up)
  er_result:u64 = call(ra,er_val) {"function":"mul"}
  ret(er_result)
block auxiliary(ai:u64,am:u64)
  e2:u64 = const() {"value":2}
  e_exp:bool = compare.eq(am,e2)
  branch e_exp exp(ai) aux2(ai,am)
block exp(ei:u64)
  e_out:u64 = call(ei) {"function":"exponent"}
  ret(e_out)
block aux2(ai2:u64,am2:u64)
  e3:u64 = const() {"value":3}
  e_log:bool = compare.eq(am2,e3)
  branch e_log logarithm(ai2) aux3(ai2,am2)
block logarithm(li:u64)
  e_lout:u64 = call(li) {"function":"log_value"}
  ret(e_lout)
block aux3(ai3:u64,am3:u64)
  e4:u64 = const() {"value":4}
  e_inv:bool = compare.eq(am3,e4)
  branch e_inv inverse(ai3) exinverse(ai3)
block inverse(ii:u64)
  e254:u64 = const() {"value":254}
  e_iout:u64 = call(ii,e254) {"function":"power"}
  ret(e_iout)
block exinverse(xi:u64)
  exi_1:u64 = const() {"value":1}
  exi_254:u64 = const() {"value":254}
  exi_v:u64 = call(xi) {"function":"exponent"}
  exi_x:u64 = bit.xor(exi_v,exi_1)
  exi_out:u64 = call(exi_x,exi_254) {"function":"power"}
  ret(exi_out)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
