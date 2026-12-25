#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original 842 add_bits numerical projection to anonymous padded caller scratch only."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_842_bit_supplied_values_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_842_add_bits_supplied_v1)
fn native_linux_842_add_bits_supplied_v1(out:mutbuf,data:u64,meta:u64) -> (u64) effects(read,write,trap) entry(start)
block start(out:mutbuf,data:u64,meta:u64)
  s_zero:u64 = const() {"value":0}
  s_one:u64 = const() {"value":1}
  s_eight:u64 = const() {"value":8}
  s_16:u64 = const() {"value":16}
  s_24:u64 = const() {"value":24}
  s_mask:u64 = const() {"value":255}
  s_7:u64 = const() {"value":7}
  s_64:u64 = const() {"value":64}
  s_size:usize = const() {"value":16}
  s_len:usize = buffer.len(out)
  s_ok0:bool = compare.eq(s_len,s_size)
  n:u64 = bit.and(meta,s_mask)
  s_b0:u64 = int.shr.checked(meta,s_eight)
  b:u64 = bit.and(s_b0,s_mask)
  s_l0:u64 = int.shr.checked(meta,s_16)
  len:u64 = bit.and(s_l0,s_mask)
  s_upper:u64 = int.shr.checked(meta,s_24)
  s_ok1:bool = compare.le(b,s_7)
  s_ok2:bool = compare.le(len,s_eight)
  s_ok3:bool = compare.eq(s_upper,s_zero)
  s_ok4:bool = bool.and(s_ok0,s_ok1)
  s_ok5:bool = bool.and(s_ok2,s_ok3)
  s_ok:bool = bool.and(s_ok4,s_ok5)
  s_nok:bool = compare.le(n,s_64)
  s_work:u64 = int.add.wrap(n,s_one)
  branch s_ok entry_valid(out,data,n,b,len,s_nok,s_work) invalid()
block entry_valid(eo:mutbuf,ed:u64,en:u64,eb:u64,el:u64,eg:bool,ew:u64)
  e_zero:u64 = const() {"value":0}
  e_one:u64 = const() {"value":1}
  e_err:u64 = const() {"value":234}
  branch eg loop(eo,ed,en,eb,el,e_zero,ew,e_one) finish(e_err,e_zero,eb,el)
block loop(lo:mutbuf,ld:u64,lr:u64,lb:u64,ll:u64,lp:u64,lw:u64,lf:u64)
  l_zero:u64 = const() {"value":0}
  l_more:bool = compare.ne(lw,l_zero)
  branch l_more choose(lo,ld,lr,lb,ll,lp,lw,lf) finish(l_zero,lp,lb,ll)
block choose(co:mutbuf,cd:u64,cr:u64,cb:u64,cl:u64,cp:u64,cw:u64,cf:u64)
  c_127:u64 = const() {"value":127}
  c_one:u64 = const() {"value":1}
  c_64:u64 = const() {"value":64}
  c_56:u64 = const() {"value":56}
  c_32:u64 = const() {"value":32}
  c_24:u64 = const() {"value":24}
  c_16:u64 = const() {"value":16}
  c_8:u64 = const() {"value":8}
  c_4:u64 = const() {"value":4}
  c_raw:u64 = bit.and(cw,c_127)
  c_n:u64 = int.sub.wrap(c_raw,c_one)
  c_bits:u64 = int.add.wrap(cb,c_n)
  c_s1:bool = compare.gt(c_bits,c_64)
  c_s2a:bool = compare.lt(cl,c_8)
  c_s2b:bool = compare.gt(c_bits,c_32)
  c_s2c:bool = compare.le(c_bits,c_56)
  c_s2d:bool = bool.and(c_s2a,c_s2b)
  c_s2:bool = bool.and(c_s2d,c_s2c)
  c_s3a:bool = compare.lt(cl,c_4)
  c_s3b:bool = compare.gt(c_bits,c_16)
  c_s3c:bool = compare.le(c_bits,c_24)
  c_s3d:bool = bool.and(c_s3a,c_s3b)
  c_s3:bool = bool.and(c_s3d,c_s3c)
  c_split23:bool = bool.or(c_s2,c_s3)
  c_split:bool = bool.or(c_s1,c_split23)
  c_mid:u64 = select(c_s2,c_16,c_8)
  c_tail:u64 = select(c_s1,c_32,c_mid)
  branch c_split split(co,cd,cr,cb,cl,cp,cw,cf,c_n,c_tail) leaf(co,cd,cr,cb,cl,cp,cw,cf,c_n,c_bits)
block split(so:mutbuf,sd:u64,sr:u64,sb:u64,sl:u64,sp:u64,sw:u64,sf:u64,sn:u64,st:u64)
  sp_err:u64 = const() {"value":234}
  sp_ok:bool = compare.gt(sn,st)
  branch sp_ok push(so,sd,sr,sb,sl,sp,sw,sf,sn,st) finish(sp_err,sp,sb,sl)
block push(po:mutbuf,pd:u64,pr:u64,pb:u64,pl:u64,pp:u64,pw:u64,pf:u64,pn:u64,pt:u64)
  p_one:u64 = const() {"value":1}
  p_7:u64 = const() {"value":7}
  p_14:u64 = const() {"value":14}
  p_rest:u64 = int.shr.checked(pw,p_7)
  p_hi:u64 = int.sub.wrap(pn,pt)
  p_h1:u64 = int.add.wrap(p_hi,p_one)
  p_l1:u64 = int.add.wrap(pt,p_one)
  p_low:u64 = int.shl.checked(p_l1,p_7)
  p_r1:u64 = int.shl.checked(p_rest,p_14)
  p_w1:u64 = bit.or(p_low,p_h1)
  p_w2:u64 = bit.or(p_w1,p_r1)
  jump loop(po,pd,pr,pb,pl,pp,p_w2,pf)
block leaf(ao:mutbuf,ad:u64,ar:u64,ab:u64,al:u64,ap:u64,aw:u64,af:u64,an:u64,at:u64)
  a_7:u64 = const() {"value":7}
  a_3:u64 = const() {"value":3}
  a_err:u64 = const() {"value":228}
  a_plus:u64 = int.add.wrap(at,a_7)
  a_ceil:u64 = int.shr.checked(a_plus,a_3)
  a_fit:bool = compare.le(a_ceil,al)
  branch a_fit value(ao,ad,ar,ab,al,ap,aw,af,an,at,a_ceil) finish(a_err,ap,ab,al)
block value(vo:mutbuf,vd:u64,vr:u64,vb:u64,vl:u64,vp:u64,vw:u64,vf:u64,vn:u64,vt:u64,vc:u64)
  v_zero:u64 = const() {"value":0}
  v_one:u64 = const() {"value":1}
  v_63:u64 = const() {"value":63}
  v_64:u64 = const() {"value":64}
  v_8:u64 = const() {"value":8}
  v_4:u64 = const() {"value":4}
  v_2:u64 = const() {"value":2}
  v_255:u64 = const() {"value":255}
  v_left:u64 = int.sub.wrap(vr,vn)
  v_shift:u64 = int.shr.checked(vd,v_left)
  v_safeshift:u64 = bit.and(vn,v_63)
  v_mask1:u64 = int.shl.checked(v_one,v_safeshift)
  v_mask2:u64 = int.sub.wrap(v_mask1,v_one)
  v_masked:u64 = bit.and(v_shift,v_mask2)
  v_first:bool = compare.ne(vf,v_zero)
  v_full:bool = compare.eq(vn,v_64)
  v_unmasked:bool = bool.or(v_first,v_full)
  v_data:u64 = select(v_unmasked,v_shift,v_masked)
  v_ix:usize = int.cast(vp) {"mode":"wrap"}
  v_old:u8 = buffer.load(vo,v_ix)
  v_old64:u64 = int.cast(v_old) {"mode":"wrap"}
  v_bshift:u64 = int.sub.wrap(v_8,vb)
  v_prefix_mask:u64 = int.shl.checked(v_255,v_bshift)
  v_prefix:u64 = bit.and(v_old64,v_prefix_mask)
  v_b1:bool = compare.le(vc,v_one)
  v_b2:bool = compare.le(vc,v_2)
  v_b4:bool = compare.le(vc,v_4)
  v_w48:u64 = select(v_b4,v_4,v_8)
  v_w24:u64 = select(v_b2,v_2,v_w48)
  v_count:u64 = select(v_b1,v_one,v_w24)
  v_empty:bool = compare.eq(vc,v_zero)
  v_ceil:u64 = select(v_empty,v_one,vc)
  v_mult:u64 = int.mul.wrap(vc,v_8)
  v_pad:u64 = int.sub.wrap(v_mult,vt)
  v_d0:u64 = int.shl.checked(v_data,v_pad)
  v_wc:u64 = int.sub.wrap(v_count,v_ceil)
  v_dshift:u64 = int.mul.wrap(v_wc,v_8)
  v_d1:u64 = int.shl.checked(v_d0,v_dshift)
  v_p1:u64 = int.sub.wrap(v_count,v_one)
  v_pshift:u64 = int.mul.wrap(v_p1,v_8)
  v_p2:u64 = int.shl.checked(v_prefix,v_pshift)
  v_word:u64 = bit.or(v_p2,v_d1)
  jump write_bytes(vo,vd,vr,vb,vl,vp,vw,vn,vt,v_count,v_word,v_zero)
block write_bytes(wo:mutbuf,wd:u64,wr:u64,wb:u64,wl:u64,wp:u64,ww:u64,wn:u64,wt:u64,wc:u64,wv:u64,wi:u64)
  w_one:u64 = const() {"value":1}
  w_eight:u64 = const() {"value":8}
  w_last:u64 = int.sub.wrap(wc,w_one)
  w_rev:u64 = int.sub.wrap(w_last,wi)
  w_shift:u64 = int.mul.wrap(w_rev,w_eight)
  w_val:u64 = int.shr.checked(wv,w_shift)
  w_byte:u8 = int.cast(w_val) {"mode":"wrap"}
  w_a:u64 = int.add.wrap(wp,wi)
  w_idx:usize = int.cast(w_a) {"mode":"wrap"}
  _ = buffer.store(wo,w_idx,w_byte)
  w_next:u64 = int.add.wrap(wi,w_one)
  w_more:bool = compare.lt(w_next,wc)
  branch w_more write_bytes(wo,wd,wr,wb,wl,wp,ww,wn,wt,wc,wv,w_next) advance(wo,wd,wr,wb,wl,wp,ww,wn,wt)
block advance(jo:mutbuf,jd:u64,jr:u64,jb:u64,jl:u64,jp:u64,jw:u64,jn:u64,jt:u64)
  j_3:u64 = const() {"value":3}
  j_7:u64 = const() {"value":7}
  j_zero:u64 = const() {"value":0}
  j_inc:u64 = int.shr.checked(jt,j_3)
  j_pos:u64 = int.add.wrap(jp,j_inc)
  j_len:u64 = int.sub.wrap(jl,j_inc)
  j_bit:u64 = bit.and(jt,j_7)
  j_remaining:u64 = int.sub.wrap(jr,jn)
  j_work:u64 = int.shr.checked(jw,j_7)
  jump loop(jo,jd,j_remaining,j_bit,j_len,j_pos,j_work,j_zero)
block finish(fs:u64,fp:u64,fb:u64,fl:u64)
  f_8:u64 = const() {"value":8}
  f_16:u64 = const() {"value":16}
  f_24:u64 = const() {"value":24}
  f_p:u64 = int.shl.checked(fp,f_8)
  f_b:u64 = int.shl.checked(fb,f_16)
  f_l:u64 = int.shl.checked(fl,f_24)
  f_v1:u64 = bit.or(fs,f_p)
  f_v2:u64 = bit.or(f_b,f_l)
  f_result:u64 = bit.or(f_v1,f_v2)
  ret(f_result)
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
