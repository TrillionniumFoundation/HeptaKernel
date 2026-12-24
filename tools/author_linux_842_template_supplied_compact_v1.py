#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original four special 842 format template value projections, with actual typed local bit writer."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_842_template_supplied_compact_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_842_template_supplied_v1)
fn native_linux_842_template_supplied_v1(input:readbuf,out:mutbuf,meta:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf,meta:u64)
  s_mask:u64 = const() {"value":255}
  s_zero:u64 = const() {"value":0}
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
  l_two:u64 = const() {"value":2}
  l_head:bool = compare.lt(lp,l_two)
  branch l_head header(li,lo,lk,la,ls,lp) data_byte(li,lo,lk,la,ls,lp)
block header(hi:readbuf,ho:mutbuf,hk:u64,ha:u64,hs:u64,hp:u64)
  h_zero:u64 = const() {"value":0}
  h_one:u64 = const() {"value":1}
  h_27:u64 = const() {"value":27}
  h_5:u64 = const() {"value":5}
  h_3:u64 = const() {"value":3}
  h_6:u64 = const() {"value":6}
  h_lo:u64 = bit.and(hk,h_one)
  h_hi:u64 = int.shr.checked(hk,h_one)
  h_shift:u64 = int.shl.checked(h_lo,h_one)
  h_swapped:u64 = bit.or(h_hi,h_shift)
  h_op:u64 = int.add.wrap(h_27,h_swapped)
  h_repeat:bool = compare.eq(hk,h_zero)
  h_repeatval:u64 = int.sub.wrap(ha,h_one)
  h_pval:u64 = select(h_repeat,h_repeatval,ha)
  h_pwidth:u64 = select(h_repeat,h_6,h_3)
  h_first:bool = compare.eq(hp,h_zero)
  h_value:u64 = select(h_first,h_op,h_pval)
  h_width:u64 = select(h_first,h_5,h_pwidth)
  jump emit(hi,ho,hk,ha,hs,hp,h_value,h_width)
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
  em_24:u64 = const() {"value":24}
  em_255:u64 = const() {"value":255}
  em_7:u64 = const() {"value":7}
  em_3:u64 = const() {"value":3}
  em_228:u64 = const() {"value":228}
  em_pos0:u64 = int.shr.checked(est,em_8)
  em_pos:u64 = bit.and(em_pos0,em_255)
  em_bit0:u64 = int.shr.checked(est,em_16)
  em_bit:u64 = bit.and(em_bit0,em_255)
  em_len:u64 = int.shr.checked(est,em_24)
  em_bits:u64 = int.add.wrap(em_bit,en)
  em_hi:u64 = int.add.wrap(em_bits,em_7)
  em_count:u64 = int.shr.checked(em_hi,em_3)
  em_fit:bool = compare.le(em_count,em_len)
  em_error:u64 = bit.or(est,em_228)
  branch em_fit store_value(ei,eo,ek,ea,ep,ev,em_pos,em_bit,em_len,em_bits,em_count) done(em_error)
block store_value(si:readbuf,so:mutbuf,sk:u64,sa:u64,sp:u64,sv:u64,spos:u64,sbit:u64,slen:u64,sbits:u64,scount:u64)
  st_one:u64 = const() {"value":1}
  st_3:u64 = const() {"value":3}
  st_7:u64 = const() {"value":7}
  st_8:u64 = const() {"value":8}
  st_16:u64 = const() {"value":16}
  st_24:u64 = const() {"value":24}
  st_255:u64 = const() {"value":255}
  st_index:usize = int.cast(spos) {"mode":"wrap"}
  st_old8:u8 = buffer.load(so,st_index)
  st_old:u64 = int.cast(st_old8) {"mode":"wrap"}
  st_pmshift:u64 = int.sub.wrap(st_8,sbit)
  st_pmask:u64 = int.shl.checked(st_255,st_pmshift)
  st_prefix:u64 = bit.and(st_old,st_pmask)
  st_rounded:u64 = int.mul.wrap(scount,st_8)
  st_pad:u64 = int.sub.wrap(st_rounded,sbits)
  st_shifted:u64 = int.shl.checked(sv,st_pad)
  st_two:bool = compare.gt(scount,st_one)
  st_upper:u64 = int.shr.checked(st_shifted,st_8)
  st_firstval:u64 = select(st_two,st_upper,st_shifted)
  st_final:u64 = bit.or(st_prefix,st_firstval)
  st_first:u8 = int.cast(st_final) {"mode":"wrap"}
  _ = buffer.store(so,st_index,st_first)
  st_inc:u64 = int.shr.checked(sbits,st_3)
  st_pos:u64 = int.add.wrap(spos,st_inc)
  st_len:u64 = int.sub.wrap(slen,st_inc)
  st_bit:u64 = bit.and(sbits,st_7)
  st_pospack:u64 = int.shl.checked(st_pos,st_8)
  st_bitpack:u64 = int.shl.checked(st_bit,st_16)
  st_lenpack:u64 = int.shl.checked(st_len,st_24)
  st_pb:u64 = bit.or(st_pospack,st_bitpack)
  st_next:u64 = bit.or(st_pb,st_lenpack)
  st_secondpos:u64 = int.add.wrap(spos,st_one)
  branch st_two second(si,so,sk,sa,sp,st_next,st_secondpos,st_shifted) advance(si,so,sk,sa,st_next,sp)
block second(xi:readbuf,xo:mutbuf,xk:u64,xa:u64,xp:u64,xs:u64,xpos:u64,xv:u64)
  xidx:usize = int.cast(xpos) {"mode":"wrap"}
  xb:u8 = int.cast(xv) {"mode":"wrap"}
  _ = buffer.store(xo,xidx,xb)
  jump advance(xi,xo,xk,xa,xs,xp)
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
