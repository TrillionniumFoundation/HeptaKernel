#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original 842 ordinary literal bit extraction and big-endian copied-value projection."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_842_literal_data_supplied_plan_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_842_literal_data_supplied_v1)
fn native_linux_842_literal_data_supplied_v1(input:readbuf,out:mutbuf,scratch:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf,scratch:mutbuf)
  s16:usize = const() {"value":16}
  s8:usize = const() {"value":8}
  sil:usize = buffer.len(input)
  sol:usize = buffer.len(out)
  ssl:usize = buffer.len(scratch)
  s_iok:bool = compare.eq(sil,s16)
  s_ook:bool = compare.eq(sol,s8)
  s_sok:bool = compare.eq(ssl,s8)
  s_io:bool = bool.and(s_iok,s_ook)
  s_ok:bool = bool.and(s_io,s_sok)
  s_zero:u64 = const() {"value":0}
  branch s_ok read(input,out,scratch,s_zero,s_zero) invalid()
block read(ri:readbuf,ro:mutbuf,rs:mutbuf,rj:u64,rv:u64)
  r1:u64 = const() {"value":1}
  r8:u64 = const() {"value":8}
  r_idx:usize = int.cast(rj) {"mode":"wrap"}
  r_b:u8 = buffer.load(rs,r_idx)
  r_v:u64 = int.cast(r_b) {"mode":"wrap"}
  r_shift:u64 = int.mul.wrap(rj,r8)
  r_word:u64 = int.shl.checked(r_v,r_shift)
  r_nextval:u64 = bit.or(rv,r_word)
  r_next:u64 = int.add.wrap(rj,r1)
  r_more:bool = compare.lt(r_next,r8)
  branch r_more read(ri,ro,rs,r_next,r_nextval) unpack(ri,ro,rs,r_nextval)
block unpack(ui:readbuf,uo:mutbuf,us:mutbuf,um:u64)
  u_flag:u64 = const() {"value":72057594037927936}
  u_zero:u64 = const() {"value":0}
  u_result:u64 = call(um) {"function":"plan"}
  u_rflag:u64 = bit.and(u_result,u_flag)
  u_read:bool = compare.ne(u_rflag,u_zero)
  branch u_read extract(ui,uo,us,u_result) done(u_result)
block extract(ei:readbuf,eo:mutbuf,es:mutbuf,er:u64)
  e0:u64 = const() {"value":0}
  e1:u64 = const() {"value":1}
  e8:u64 = const() {"value":8}
  e16:u64 = const() {"value":16}
  e255:u64 = const() {"value":255}
  e_mask:u64 = const() {"value":72057594037927935}
  e_nr:u64 = int.shr.checked(er,e8)
  en:u64 = bit.and(e_nr,e255)
  e_br:u64 = int.shr.checked(er,e16)
  eb:u64 = bit.and(e_br,e255)
  e_nz:bool = compare.ne(eb,e0)
  e_extra:u64 = select(e_nz,e1,e0)
  e_need:u64 = int.add.wrap(en,e_extra)
  e_result:u64 = bit.and(er,e_mask)
  jump read_bytes(ei,eo,es,en,eb,e_need,e_result,e0,e0)
block read_bytes(vi:readbuf,vo:mutbuf,vs:mutbuf,vn:u64,vb:u64,vneed:u64,vresult:u64,vj:u64,vv:u64)
  v1:u64 = const() {"value":1}
  v8:u64 = const() {"value":8}
  v_idx:usize = int.cast(vj) {"mode":"wrap"}
  v_b:u8 = buffer.load(vi,v_idx)
  v_b64:u64 = int.cast(v_b) {"mode":"wrap"}
  v_shift:u64 = int.shl.checked(vv,v8)
  v_word:u64 = bit.or(v_shift,v_b64)
  v_next:u64 = int.add.wrap(vj,v1)
  v_more:bool = compare.lt(v_next,vneed)
  branch v_more read_bytes(vi,vo,vs,vn,vb,vneed,vresult,v_next,v_word) extract_value(vo,vs,vn,vb,vneed,vresult,v_word)
block extract_value(xo:mutbuf,xs:mutbuf,xn:u64,xb:u64,xneed:u64,xresult:u64,xv:u64)
  x0:u64 = const() {"value":0}
  x1:u64 = const() {"value":1}
  x8:u64 = const() {"value":8}
  x32:u64 = const() {"value":32}
  x63:u64 = const() {"value":63}
  x64:u64 = const() {"value":64}
  x255:u64 = const() {"value":255}
  x_count:u64 = int.mul.wrap(xneed,x8)
  x_bits:u64 = int.mul.wrap(xn,x8)
  x_used:u64 = int.add.wrap(x_bits,xb)
  x_pad:u64 = int.sub.wrap(x_count,x_used)
  x_raw:u64 = int.shr.checked(xv,x_pad)
  x_sm:u64 = bit.and(x_bits,x63)
  x_m0:u64 = int.shl.checked(x1,x_sm)
  x_mask:u64 = int.sub.wrap(x_m0,x1)
  x_v0:u64 = bit.and(x_raw,x_mask)
  x_full:bool = compare.eq(x_bits,x64)
  x_value:u64 = select(x_full,x_raw,x_v0)
  x_pos0:u64 = int.shr.checked(xresult,x32)
  x_pos:u64 = bit.and(x_pos0,x255)
  jump write_bytes(xo,xs,x_pos,xresult,x_value,x0)
block write_bytes(wo:mutbuf,ws:mutbuf,wn:u64,wr:u64,wv:u64,wi:u64)
  w8:u64 = const() {"value":8}
  wshift:u64 = int.mul.wrap(wi,w8)
  wval:u64 = int.shr.checked(wv,wshift)
  wbyte:u8 = int.cast(wval) {"mode":"wrap"}
  widx:usize = int.cast(wi) {"mode":"wrap"}
  _ = buffer.store(ws,widx,wbyte)
  w_write:bool = compare.lt(wi,wn)
  branch w_write write_out(wo,ws,wn,wr,wv,wi) advance(wo,ws,wn,wr,wv,wi)
block write_out(po:mutbuf,ps:mutbuf,pn:u64,pr:u64,pv:u64,pi:u64)
  p1:u64 = const() {"value":1}
  p8:u64 = const() {"value":8}
  p_last:u64 = int.sub.wrap(pn,p1)
  p_rev:u64 = int.sub.wrap(p_last,pi)
  p_shift:u64 = int.mul.wrap(p_rev,p8)
  p_val:u64 = int.shr.checked(pv,p_shift)
  p_byte:u8 = int.cast(p_val) {"mode":"wrap"}
  p_idx:usize = int.cast(pi) {"mode":"wrap"}
  _ = buffer.store(po,p_idx,p_byte)
  jump advance(po,ps,pn,pr,pv,pi)
block advance(jo:mutbuf,js:mutbuf,jn:u64,jr:u64,jv:u64,ji:u64)
  j_1:u64 = const() {"value":1}
  j_8:u64 = const() {"value":8}
  j_next:u64 = int.add.wrap(ji,j_1)
  j_more:bool = compare.lt(j_next,j_8)
  branch j_more write_bytes(jo,js,jn,jr,jv,j_next) done(jr)
block done(r:u64)
  ret(r)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn plan(meta:u64) -> (u64) effects(trap) entry(start)
block start(meta:u64)
  a0:u64 = const() {"value":0}
  a1:u64 = const() {"value":1}
  a7:u64 = const() {"value":7}
  a8:u64 = const() {"value":8}
  a16:u64 = const() {"value":16}
  a24:u64 = const() {"value":24}
  a32:u64 = const() {"value":32}
  a255:u64 = const() {"value":255}
  a_blmask:u64 = const() {"value":16776960}
  a_omask:u64 = const() {"value":4278190080}
  an:u64 = bit.and(meta,a255)
  ab0:u64 = int.shr.checked(meta,a8)
  ab:u64 = bit.and(ab0,a255)
  al0:u64 = int.shr.checked(meta,a16)
  al:u64 = bit.and(al0,a255)
  ac0:u64 = int.shr.checked(meta,a24)
  ac:u64 = bit.and(ac0,a255)
  ah:u64 = int.shr.checked(meta,a32)
  a_nok:bool = compare.ne(an,a0)
  a_bok:bool = compare.le(ab,a7)
  a_lok:bool = compare.le(al,a8)
  a_cok:bool = compare.le(ac,a8)
  a_hok:bool = compare.eq(ah,a0)
  a_v1:bool = bool.and(a_nok,a_bok)
  a_v2:bool = bool.and(a_lok,a_cok)
  a_v3:bool = bool.and(a_v1,a_v2)
  a_ok:bool = bool.and(a_v3,a_hok)
  a_bl0:u64 = bit.and(meta,a_blmask)
  a_o0:u64 = bit.and(meta,a_omask)
  a_bl:u64 = int.shl.checked(a_bl0,a8)
  a_o:u64 = int.shl.checked(a_o0,a16)
  a_base:u64 = bit.or(a_bl,a_o)
  branch a_ok capacity(an,ab,al,ac,a_base) invalid()
block capacity(cn:u64,cb:u64,cl:u64,cc:u64,cs:u64)
  c228:u64 = const() {"value":228}
  cfit:bool = compare.le(cn,cc)
  cerr:u64 = bit.or(cs,c228)
  branch cfit input_capacity(cn,cb,cl,cs) done(cerr)
block input_capacity(in_:u64,ib:u64,il:u64,is_:u64)
  i0:u64 = const() {"value":0}
  i1:u64 = const() {"value":1}
  inz:bool = compare.ne(ib,i0)
  ix:u64 = select(inz,i1,i0)
  ineed:u64 = int.add.wrap(in_,ix)
  ifit:bool = compare.le(ineed,il)
  branch ifit success(in_,is_) failure(in_,ib,il,is_)
block success(sn:u64,ss:u64)
  s0:u64 = const() {"value":0}
  s2:u64 = const() {"value":2}
  s4:u64 = const() {"value":4}
  s8:u64 = const() {"value":8}
  s24:u64 = const() {"value":24}
  s32:u64 = const() {"value":32}
  s40:u64 = const() {"value":40}
  s234:u64 = const() {"value":234}
  sflag:u64 = const() {"value":72057594037927936}
  s2ok:bool = compare.eq(sn,s2)
  s4ok:bool = compare.eq(sn,s4)
  s8ok:bool = compare.eq(sn,s8)
  s24ok:bool = bool.or(s2ok,s4ok)
  sok:bool = bool.or(s24ok,s8ok)
  sout:u64 = select(sok,sn,s0)
  sstatus:u64 = select(sok,s0,s234)
  sip:u64 = int.shl.checked(sn,s8)
  sremain:u64 = int.shl.checked(sn,s24)
  sop:u64 = int.shl.checked(sout,s32)
  sor:u64 = int.shl.checked(sout,s40)
  sv0:u64 = int.sub.wrap(ss,sremain)
  sv1:u64 = int.sub.wrap(sv0,sor)
  sv2:u64 = bit.or(sv1,sip)
  sv3:u64 = bit.or(sv2,sop)
  sv4:u64 = bit.or(sv3,sstatus)
  sr:u64 = bit.or(sv4,sflag)
  ret(sr)
block failure(yn:u64,yb:u64,yl:u64,ys:u64)
  y0:u64 = const() {"value":0}
  y2:u64 = const() {"value":2}
  y3:u64 = const() {"value":3}
  y4:u64 = const() {"value":4}
  y5:u64 = const() {"value":5}
  y6:u64 = const() {"value":6}
  y7:u64 = const() {"value":7}
  y8:u64 = const() {"value":8}
  y15:u64 = const() {"value":15}
  y24:u64 = const() {"value":24}
  y181:u64 = const() {"value":181}
  y_nz:bool = compare.ne(yb,y0)
  y_tbl2:u64 = const() {"value":512}
  y_tbl4:u64 = const() {"value":209408}
  y_tbl5:u64 = const() {"value":4456448}
  y_tbl6:u64 = const() {"value":89338368}
  y_tbl9:u64 = const() {"value":256}
  y_tbl11:u64 = const() {"value":205056}
  y_tbl12:u64 = const() {"value":4390912}
  y_tbl13:u64 = const() {"value":88285440}
  y_tbl15:u64 = const() {"value":31763669248}
  y_is2:bool = compare.eq(yn,y2)
  y_is3:bool = compare.eq(yn,y3)
  y_is4:bool = compare.eq(yn,y4)
  y_is5:bool = compare.eq(yn,y5)
  y_is6:bool = compare.eq(yn,y6)
  y_is7:bool = compare.eq(yn,y7)
  y_is8:bool = compare.eq(yn,y8)
  y_a3:u64 = select(y_is3,y_tbl2,y0)
  y_a5:u64 = select(y_is5,y_tbl4,y_a3)
  y_a6:u64 = select(y_is6,y_tbl5,y_a5)
  y_a7:u64 = select(y_is7,y_tbl6,y_a6)
  y_b2:u64 = select(y_is2,y_tbl9,y0)
  y_b4:u64 = select(y_is4,y_tbl11,y_b2)
  y_b5:u64 = select(y_is5,y_tbl12,y_b4)
  y_b6:u64 = select(y_is6,y_tbl13,y_b5)
  y_b8:u64 = select(y_is8,y_tbl15,y_b6)
  y_table:u64 = select(y_nz,y_b8,y_a7)
  y_shift:u64 = int.mul.wrap(yl,y4)
  y_val:u64 = int.shr.checked(y_table,y_shift)
  y_cur:u64 = bit.and(y_val,y15)
  y_ip:u64 = int.shl.checked(y_cur,y8)
  y_rem:u64 = int.shl.checked(y_cur,y24)
  y_base:u64 = int.sub.wrap(ys,y_rem)
  y_v:u64 = bit.or(y_base,y_ip)
  yr:u64 = bit.or(y_v,y181)
  ret(yr)
block done(r:u64)
  ret(r)
block invalid()
  a_bad:u64 = const() {"value":9223372036854775808}
  ret(a_bad)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
