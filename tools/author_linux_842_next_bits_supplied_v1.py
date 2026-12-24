#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original 842 next_bits numerical extraction from anonymous padded caller scratch only."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_842_next_bits_supplied_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_842_next_bits_supplied_v1)
fn native_linux_842_next_bits_supplied_v1(input:readbuf,out:mutbuf,meta:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf,meta:u64)
  s_zero:u64 = const() {"value":0}
  s_one:u64 = const() {"value":1}
  s_eight:u64 = const() {"value":8}
  s_16:u64 = const() {"value":16}
  s_24:u64 = const() {"value":24}
  s_mask:u64 = const() {"value":255}
  s_7:u64 = const() {"value":7}
  s_64:u64 = const() {"value":64}
  s_size:usize = const() {"value":16}
  s_olen:usize = const() {"value":8}
  s_len:usize = buffer.len(input)
  s_outlen:usize = buffer.len(out)
  s_iok:bool = compare.eq(s_len,s_size)
  s_ook:bool = compare.eq(s_outlen,s_olen)
  s_ok0:bool = bool.and(s_iok,s_ook)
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
  s_nz:bool = compare.ne(n,s_zero)
  s_ok6:bool = bool.and(s_ok4,s_ok5)
  s_ok:bool = bool.and(s_ok6,s_nz)
  s_nok:bool = compare.le(n,s_64)
  s_work:u64 = int.add.wrap(n,s_one)
  branch s_ok entry_valid(input,out,b,len,s_nok,s_work) invalid()
block entry_valid(ei:readbuf,eo:mutbuf,eb:u64,el:u64,eg:bool,ew:u64)
  e_zero:u64 = const() {"value":0}
  e_err:u64 = const() {"value":234}
  branch eg loop(ei,eo,eb,el,e_zero,ew,e_zero) finish(e_err,e_zero,eb,el)
block loop(li:readbuf,lo:mutbuf,lb:u64,ll:u64,lp:u64,lw:u64,la:u64)
  l_zero:u64 = const() {"value":0}
  l_more:bool = compare.ne(lw,l_zero)
  branch l_more choose(li,lo,lb,ll,lp,lw,la) write_value(lo,lp,lb,ll,la,l_zero)
block choose(ci:readbuf,co:mutbuf,cb:u64,cl:u64,cp:u64,cw:u64,ca:u64)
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
  branch c_split push(ci,co,cb,cl,cp,cw,ca,c_n,c_tail) leaf(ci,co,cb,cl,cp,cw,ca,c_n,c_bits)
block push(pi:readbuf,po:mutbuf,pb:u64,pl:u64,pp:u64,pw:u64,pa:u64,pn:u64,pt:u64)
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
  jump loop(pi,po,pb,pl,pp,p_w2,pa)
block leaf(ai:readbuf,ao:mutbuf,ab:u64,al:u64,ap:u64,aw:u64,aa:u64,an:u64,at:u64)
  a_7:u64 = const() {"value":7}
  a_3:u64 = const() {"value":3}
  a_zero:u64 = const() {"value":0}
  a_err:u64 = const() {"value":181}
  a_plus:u64 = int.add.wrap(at,a_7)
  a_ceil:u64 = int.shr.checked(a_plus,a_3)
  a_fit:bool = compare.le(a_ceil,al)
  branch a_fit read(ai,ao,ab,al,ap,aw,aa,an,at,a_ceil,a_zero,a_zero) finish(a_err,ap,ab,al)
block read(ri:readbuf,ro:mutbuf,rb:u64,rl:u64,rp:u64,rw:u64,ra:u64,rn:u64,rt:u64,rc:u64,rj:u64,rv:u64)
  r_one:u64 = const() {"value":1}
  r_8:u64 = const() {"value":8}
  r_pos:u64 = int.add.wrap(rp,rj)
  r_idx:usize = int.cast(r_pos) {"mode":"wrap"}
  r_byte:u8 = buffer.load(ri,r_idx)
  r_b64:u64 = int.cast(r_byte) {"mode":"wrap"}
  r_shift:u64 = int.shl.checked(rv,r_8)
  r_val:u64 = bit.or(r_shift,r_b64)
  r_next:u64 = int.add.wrap(rj,r_one)
  r_more:bool = compare.lt(r_next,rc)
  branch r_more read(ri,ro,rb,rl,rp,rw,ra,rn,rt,rc,r_next,r_val) advance(ri,ro,rb,rl,rp,rw,ra,rn,rt,rc,r_val)
block advance(ji:readbuf,jo:mutbuf,jb:u64,jl:u64,jp:u64,jw:u64,ja:u64,jn:u64,jt:u64,jc:u64,jv:u64)
  j_one:u64 = const() {"value":1}
  j_3:u64 = const() {"value":3}
  j_7:u64 = const() {"value":7}
  j_8:u64 = const() {"value":8}
  j_63:u64 = const() {"value":63}
  j_64:u64 = const() {"value":64}
  j_countbits:u64 = int.mul.wrap(jc,j_8)
  j_pad:u64 = int.sub.wrap(j_countbits,jt)
  j_raw:u64 = int.shr.checked(jv,j_pad)
  j_safeshift:u64 = bit.and(jn,j_63)
  j_mask0:u64 = int.shl.checked(j_one,j_safeshift)
  j_mask:u64 = int.sub.wrap(j_mask0,j_one)
  j_masked:u64 = bit.and(j_raw,j_mask)
  j_full:bool = compare.eq(jn,j_64)
  j_val:u64 = select(j_full,j_raw,j_masked)
  j_accshift:u64 = int.shl.checked(ja,j_safeshift)
  j_acc:u64 = bit.or(j_accshift,j_val)
  j_inc:u64 = int.shr.checked(jt,j_3)
  j_pos:u64 = int.add.wrap(jp,j_inc)
  j_len:u64 = int.sub.wrap(jl,j_inc)
  j_bit:u64 = bit.and(jt,j_7)
  j_work:u64 = int.shr.checked(jw,j_7)
  jump loop(ji,jo,j_bit,j_len,j_pos,j_work,j_acc)
block write_value(vo:mutbuf,vp:u64,vb:u64,vl:u64,va:u64,vi:u64)
  v_one:u64 = const() {"value":1}
  v_eight:u64 = const() {"value":8}
  v_zero:u64 = const() {"value":0}
  v_shift:u64 = int.mul.wrap(vi,v_eight)
  v_word:u64 = int.shr.checked(va,v_shift)
  v_byte:u8 = int.cast(v_word) {"mode":"wrap"}
  v_idx:usize = int.cast(vi) {"mode":"wrap"}
  _ = buffer.store(vo,v_idx,v_byte)
  v_next:u64 = int.add.wrap(vi,v_one)
  v_more:bool = compare.lt(v_next,v_eight)
  branch v_more write_value(vo,vp,vb,vl,va,v_next) finish(v_zero,vp,vb,vl)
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
