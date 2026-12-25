#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original four special 842 format template value projections, with actual typed local bit writer."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_842_template_supplied_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_842_template_supplied_v1)
import native_linux_842_add_bits_at_supplied_v1(mutbuf,u64,u64) -> (u64) effects(read,write,trap)
fn native_linux_842_template_supplied_v1(input:readbuf,out:mutbuf,meta:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf,meta:u64)
  s_mask:u64 = const() {"value":255}
  s_zero:u64 = const() {"value":0}
  s_1:u64 = const() {"value":1}
  s_3:u64 = const() {"value":3}
  s_7:u64 = const() {"value":7}
  s_8:u64 = const() {"value":8}
  s_16:u64 = const() {"value":16}
  s_24:u64 = const() {"value":24}
  s_32:u64 = const() {"value":32}
  s_in:usize = const() {"value":7}
  s_out:usize = const() {"value":16}
  s_il:usize = buffer.len(input)
  s_ol:usize = buffer.len(out)
  s_iok:bool = compare.eq(s_il,s_in)
  s_ook:bool = compare.eq(s_ol,s_out)
  kind:u64 = bit.and(meta,s_mask)
  s_arg0:u64 = int.shr.checked(meta,s_8)
  arg:u64 = bit.and(s_arg0,s_mask)
  s_bit0:u64 = int.shr.checked(meta,s_16)
  bit:u64 = bit.and(s_bit0,s_mask)
  s_len0:u64 = int.shr.checked(meta,s_24)
  len:u64 = bit.and(s_len0,s_mask)
  s_high:u64 = int.shr.checked(meta,s_32)
  s_kok:bool = compare.le(kind,s_3)
  s_bok:bool = compare.le(bit,s_7)
  s_lok:bool = compare.le(len,s_8)
  s_hok:bool = compare.eq(s_high,s_zero)
  s_shape:bool = bool.and(s_iok,s_ook)
  s_params:bool = bool.and(s_kok,s_bok)
  s_more:bool = bool.and(s_lok,s_hok)
  s_ok1:bool = bool.and(s_shape,s_params)
  s_ok:bool = bool.and(s_ok1,s_more)
  s_b1:u64 = int.shl.checked(bit,s_16)
  s_l1:u64 = int.shl.checked(len,s_24)
  s_state:u64 = bit.or(s_b1,s_l1)
  branch s_ok domain(input,out,kind,arg,s_state) invalid()
block domain(di:readbuf,do:mutbuf,dk:u64,da:u64,ds:u64)
  d_zero:u64 = const() {"value":0}
  d_one:u64 = const() {"value":1}
  d_7:u64 = const() {"value":7}
  d_64:u64 = const() {"value":64}
  d_repeat:bool = compare.eq(dk,d_zero)
  d_short:bool = compare.eq(dk,d_one)
  d_argnonzero:bool = compare.ne(da,d_zero)
  d_repeatmax:bool = compare.le(da,d_64)
  d_shortmax:bool = compare.le(da,d_7)
  d_r1:bool = bool.and(d_repeat,d_repeatmax)
  d_s1:bool = bool.and(d_short,d_shortmax)
  d_rs:bool = bool.or(d_r1,d_s1)
  d_args:bool = bool.and(d_rs,d_argnonzero)
  d_other:bool = compare.gt(dk,d_one)
  d_ok:bool = bool.or(d_args,d_other)
  branch d_ok loop(di,do,dk,da,ds,d_zero) einval(ds)
block einval(es:u64)
  e_error:u64 = const() {"value":234}
  er:u64 = bit.or(es,e_error)
  ret(er)
block loop(li:readbuf,lo:mutbuf,lk:u64,la:u64,ls:u64,lp:u64)
  l_zero:u64 = const() {"value":0}
  l_one:u64 = const() {"value":1}
  l_first:bool = compare.eq(lp,l_zero)
  branch l_first opcode(li,lo,lk,la,ls,lp) after_first(li,lo,lk,la,ls,lp)
block opcode(oi:readbuf,oo:mutbuf,ok:u64,oa:u64,os:u64,op:u64)
  o_zero:u64 = const() {"value":0}
  o_one:u64 = const() {"value":1}
  o_two:u64 = const() {"value":2}
  o_27:u64 = const() {"value":27}
  o_29:u64 = const() {"value":29}
  o_28:u64 = const() {"value":28}
  o_30:u64 = const() {"value":30}
  o_five:u64 = const() {"value":5}
  o_r:bool = compare.eq(ok,o_zero)
  o_s:bool = compare.eq(ok,o_one)
  o_z:bool = compare.eq(ok,o_two)
  o_vz:u64 = select(o_z,o_28,o_30)
  o_vs:u64 = select(o_s,o_29,o_vz)
  o_val:u64 = select(o_r,o_27,o_vs)
  jump emit(oi,oo,ok,oa,os,op,o_val,o_five)
block after_first(ai:readbuf,ao:mutbuf,ak:u64,aa:u64,as_:u64,ap:u64)
  a_one:u64 = const() {"value":1}
  a_firstarg:bool = compare.eq(ap,a_one)
  branch a_firstarg param(ai,ao,ak,aa,as_,ap) data_byte(ai,ao,ak,aa,as_,ap)
block param(pi:readbuf,po:mutbuf,pk:u64,pa:u64,ps:u64,pp:u64)
  p_zero:u64 = const() {"value":0}
  p_one:u64 = const() {"value":1}
  p_three:u64 = const() {"value":3}
  p_six:u64 = const() {"value":6}
  p_repeat:bool = compare.eq(pk,p_zero)
  p_r:u64 = int.sub.wrap(pa,p_one)
  p_v:u64 = select(p_repeat,p_r,pa)
  p_n:u64 = select(p_repeat,p_six,p_three)
  jump emit(pi,po,pk,pa,ps,pp,p_v,p_n)
block data_byte(bi:readbuf,bo:mutbuf,bk:u64,ba:u64,bs:u64,bp:u64)
  b_two:u64 = const() {"value":2}
  b_eight:u64 = const() {"value":8}
  b_pos:u64 = int.sub.wrap(bp,b_two)
  b_idx:usize = int.cast(b_pos) {"mode":"wrap"}
  b_value:u8 = buffer.load(bi,b_idx)
  b_wide:u64 = int.cast(b_value) {"mode":"wrap"}
  jump emit(bi,bo,bk,ba,bs,bp,b_wide,b_eight)
block emit(ei:readbuf,eo:mutbuf,ek:u64,ea:u64,est:u64,ep:u64,ev:u64,en:u64)
  em_8:u64 = const() {"value":8}
  em_16:u64 = const() {"value":16}
  em_mask:u64 = const() {"value":16776960}
  em_mask2:u64 = const() {"value":4278190080}
  em_status_mask:u64 = const() {"value":255}
  em_zero:u64 = const() {"value":0}
  em_right:u64 = int.shr.checked(est,em_8)
  em_bl:u64 = bit.and(em_right,em_mask)
  em_left:u64 = int.shl.checked(est,em_16)
  em_cursor:u64 = bit.and(em_left,em_mask2)
  em_m1:u64 = bit.or(em_bl,em_cursor)
  em_meta:u64 = bit.or(em_m1,en)
  em_result:u64 = call(eo,ev,em_meta) {"function":"native_linux_842_add_bits_at_supplied_v1"}
  em_status:u64 = bit.and(em_result,em_status_mask)
  em_fail:bool = compare.ne(em_status,em_zero)
  branch em_fail done(em_result) advance(ei,eo,ek,ea,em_result,ep)
block advance(ji:readbuf,jo:mutbuf,jk:u64,ja:u64,js:u64,jp:u64)
  j_one:u64 = const() {"value":1}
  j_zero:u64 = const() {"value":0}
  j_next:u64 = int.add.wrap(jp,j_one)
  j_short:bool = compare.eq(jk,j_one)
  j_repeat:bool = compare.eq(jk,j_zero)
  j_left:bool = compare.le(jp,ja)
  j_more_short:bool = bool.and(j_short,j_left)
  j_first:bool = compare.eq(jp,j_zero)
  j_more_repeat:bool = bool.and(j_repeat,j_first)
  j_more:bool = bool.or(j_more_short,j_more_repeat)
  branch j_more loop(ji,jo,jk,ja,js,j_next) done(js)
block done(res:u64)
  ret(res)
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
