#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original 842 ordinary literal bit extraction and big-endian copied-value projection."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_842_literal_data_supplied_compact_v1.hepta'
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
  u0:u64 = const() {"value":0}
  u7:u64 = const() {"value":7}
  u8:u64 = const() {"value":8}
  u16:u64 = const() {"value":16}
  u24:u64 = const() {"value":24}
  u32:u64 = const() {"value":32}
  u255:u64 = const() {"value":255}
  un:u64 = bit.and(um,u255)
  ub0:u64 = int.shr.checked(um,u8)
  ub:u64 = bit.and(ub0,u255)
  ul0:u64 = int.shr.checked(um,u16)
  ul:u64 = bit.and(ul0,u255)
  uc0:u64 = int.shr.checked(um,u24)
  uc:u64 = bit.and(uc0,u255)
  uh:u64 = int.shr.checked(um,u32)
  u_nok:bool = compare.ne(un,u0)
  u_bok:bool = compare.le(ub,u7)
  u_lok:bool = compare.le(ul,u8)
  u_cok:bool = compare.le(uc,u8)
  u_hok:bool = compare.eq(uh,u0)
  u_v1:bool = bool.and(u_nok,u_bok)
  u_v2:bool = bool.and(u_lok,u_cok)
  u_v3:bool = bool.and(u_v1,u_v2)
  u_ok:bool = bool.and(u_v3,u_hok)
  branch u_ok capacity(ui,uo,us,un,ub,ul,uc) invalid()
block capacity(ci:readbuf,co:mutbuf,cs:mutbuf,cn:u64,cb:u64,cl:u64,cc:u64)
  c0:u64 = const() {"value":0}
  c228:u64 = const() {"value":228}
  c_fit:bool = compare.le(cn,cc)
  branch c_fit read_fit(ci,co,cs,cn,cb,cl,cc) finalize(c228,c0,cb,cl,c0,cc)
block read_fit(fi:readbuf,fo:mutbuf,fs:mutbuf,fn_:u64,fb:u64,fl:u64,fc:u64)
  f0:u64 = const() {"value":0}
  f1:u64 = const() {"value":1}
  f_nz:bool = compare.ne(fb,f0)
  f_extra:u64 = select(f_nz,f1,f0)
  f_need:u64 = int.add.wrap(fn_,f_extra)
  f_fit:bool = compare.le(f_need,fl)
  branch f_fit read_bytes(fi,fo,fs,fn_,fb,fl,fc,f_need,f0,f0) fail_cursor(fn_,fb,fl,fc)
block fail_cursor(yn:u64,yb:u64,yl:u64,yc:u64)
  y0:u64 = const() {"value":0}
  y1:u64 = const() {"value":1}
  y2:u64 = const() {"value":2}
  y3:u64 = const() {"value":3}
  y4:u64 = const() {"value":4}
  y5:u64 = const() {"value":5}
  y6:u64 = const() {"value":6}
  y7:u64 = const() {"value":7}
  y8:u64 = const() {"value":8}
  y15:u64 = const() {"value":15}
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
  y_rem:u64 = int.sub.wrap(yl,y_cur)
  y_181:u64 = const() {"value":181}
  jump finalize(y_181,y_cur,yb,y_rem,y0,yc)
block read_bytes(vi:readbuf,vo:mutbuf,vs:mutbuf,vn:u64,vb:u64,vl:u64,vc:u64,vneed:u64,vj:u64,vv:u64)
  v1:u64 = const() {"value":1}
  v8:u64 = const() {"value":8}
  v_idx:usize = int.cast(vj) {"mode":"wrap"}
  v_b:u8 = buffer.load(vi,v_idx)
  v_b64:u64 = int.cast(v_b) {"mode":"wrap"}
  v_shift:u64 = int.shl.checked(vv,v8)
  v_word:u64 = bit.or(v_shift,v_b64)
  v_next:u64 = int.add.wrap(vj,v1)
  v_more:bool = compare.lt(v_next,vneed)
  branch v_more read_bytes(vi,vo,vs,vn,vb,vl,vc,vneed,v_next,v_word) extract_value(vo,vs,vn,vb,vl,vc,vneed,v_word)
block extract_value(eo:mutbuf,es:mutbuf,en:u64,eb:u64,el:u64,ec:u64,eneed:u64,ev:u64)
  e0:u64 = const() {"value":0}
  e1:u64 = const() {"value":1}
  e8:u64 = const() {"value":8}
  e63:u64 = const() {"value":63}
  e64:u64 = const() {"value":64}
  ecount:u64 = int.mul.wrap(eneed,e8)
  ebits:u64 = int.mul.wrap(en,e8)
  eused:u64 = int.add.wrap(ebits,eb)
  epad:u64 = int.sub.wrap(ecount,eused)
  eraw:u64 = int.shr.checked(ev,epad)
  esm:u64 = bit.and(ebits,e63)
  emask0:u64 = int.shl.checked(e1,esm)
  emask:u64 = int.sub.wrap(emask0,e1)
  eval0:u64 = bit.and(eraw,emask)
  efull:bool = compare.eq(ebits,e64)
  eval:u64 = select(efull,eraw,eval0)
  elen:u64 = int.sub.wrap(el,en)
  e2:u64 = const() {"value":2}
  e4:u64 = const() {"value":4}
  e234:u64 = const() {"value":234}
  e2ok:bool = compare.eq(en,e2)
  e4ok:bool = compare.eq(en,e4)
  e8ok:bool = compare.eq(en,e8)
  e24:bool = bool.or(e2ok,e4ok)
  evalid:bool = bool.or(e24,e8ok)
  eout:u64 = select(evalid,en,e0)
  estatus:u64 = select(evalid,e0,e234)
  eoutlen:u64 = int.sub.wrap(ec,eout)
  jump write_bytes(eo,es,en,eb,elen,eoutlen,eval,eout,estatus,e0)
block write_bytes(so:mutbuf,ss:mutbuf,sn:u64,sb:u64,sl:u64,sc:u64,sv:u64,sout:u64,st:u64,sj:u64)
  a8:u64 = const() {"value":8}
  a_shift:u64 = int.mul.wrap(sj,a8)
  a_v:u64 = int.shr.checked(sv,a_shift)
  a_b:u8 = int.cast(a_v) {"mode":"wrap"}
  a_i:usize = int.cast(sj) {"mode":"wrap"}
  _ = buffer.store(ss,a_i,a_b)
  a_write:bool = compare.lt(sj,sout)
  branch a_write write_out(so,ss,sn,sb,sl,sc,sv,sout,st,sj) advance(so,ss,sn,sb,sl,sc,sv,sout,st,sj)
block write_out(po:mutbuf,ps:mutbuf,pn:u64,pb:u64,pl:u64,pc:u64,pv:u64,pout:u64,pt:u64,pi:u64)
  p1:u64 = const() {"value":1}
  p8:u64 = const() {"value":8}
  p_last:u64 = int.sub.wrap(pout,p1)
  p_rev:u64 = int.sub.wrap(p_last,pi)
  p_shift:u64 = int.mul.wrap(p_rev,p8)
  p_val:u64 = int.shr.checked(pv,p_shift)
  p_byte:u8 = int.cast(p_val) {"mode":"wrap"}
  p_idx:usize = int.cast(pi) {"mode":"wrap"}
  _ = buffer.store(po,p_idx,p_byte)
  jump advance(po,ps,pn,pb,pl,pc,pv,pout,pt,pi)
block advance(jo:mutbuf,js:mutbuf,jn:u64,jb:u64,jl:u64,jc:u64,jv:u64,jout:u64,jt:u64,ji:u64)
  j1:u64 = const() {"value":1}
  j8:u64 = const() {"value":8}
  j_next:u64 = int.add.wrap(ji,j1)
  j_more:bool = compare.lt(j_next,j8)
  branch j_more write_bytes(jo,js,jn,jb,jl,jc,jv,jout,jt,j_next) finalize(jt,jn,jb,jl,jout,jc)
block finalize(fs_:u64,fi_:u64,fb_:u64,fl_:u64,fo_:u64,fc_:u64)
  z8:u64 = const() {"value":8}
  z16:u64 = const() {"value":16}
  z24:u64 = const() {"value":24}
  z32:u64 = const() {"value":32}
  z40:u64 = const() {"value":40}
  z_i:u64 = int.shl.checked(fi_,z8)
  z_b:u64 = int.shl.checked(fb_,z16)
  z_l:u64 = int.shl.checked(fl_,z24)
  z_o:u64 = int.shl.checked(fo_,z32)
  z_c:u64 = int.shl.checked(fc_,z40)
  z_a1:u64 = bit.or(fs_,z_i)
  z_a2:u64 = bit.or(z_b,z_l)
  z_a3:u64 = bit.or(z_o,z_c)
  z_a4:u64 = bit.or(z_a1,z_a2)
  z_result:u64 = bit.or(z_a4,z_a3)
  ret(z_result)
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
