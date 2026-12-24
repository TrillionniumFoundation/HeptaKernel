#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Three original glyph rotation value geometries on anonymous packed matrices, no display/device."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_font_glyph_rotate_supplied_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_font_glyph_rotate_supplied_v1)
fn native_linux_font_glyph_rotate_supplied_v1(input:readbuf,out:mutbuf,meta:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf,meta:u64)
  s_zero:u64 = const() {"value":0}
  s_one:u64 = const() {"value":1}
  s_two:u64 = const() {"value":2}
  s_3:u64 = const() {"value":3}
  s_7:u64 = const() {"value":7}
  s_8:u64 = const() {"value":8}
  s_16:u64 = const() {"value":16}
  s_24:u64 = const() {"value":24}
  s_64:u64 = const() {"value":64}
  s_255:u64 = const() {"value":255}
  w:u64 = bit.and(meta,s_255)
  s_hr:u64 = int.shr.checked(meta,s_8)
  h:u64 = bit.and(s_hr,s_255)
  s_mr:u64 = int.shr.checked(meta,s_16)
  mode:u64 = bit.and(s_mr,s_255)
  s_upper:u64 = int.shr.checked(meta,s_24)
  s_wok:bool = compare.le(w,s_64)
  s_hok:bool = compare.le(h,s_64)
  s_mok:bool = compare.le(mode,s_two)
  s_uok:bool = compare.eq(s_upper,s_zero)
  s_wh:bool = bool.and(s_wok,s_hok)
  s_mu:bool = bool.and(s_mok,s_uok)
  s_metaok:bool = bool.and(s_wh,s_mu)
  s_flip:bool = compare.ne(mode,s_one)
  ow:u64 = select(s_flip,h,w)
  oh:u64 = select(s_flip,w,h)
  s_w7:u64 = int.add.wrap(w,s_7)
  ip:u64 = int.shr.checked(s_w7,s_3)
  s_ow7:u64 = int.add.wrap(ow,s_7)
  op:u64 = int.shr.checked(s_ow7,s_3)
  s_inlen:u64 = int.mul.wrap(ip,h)
  s_outlen:u64 = int.mul.wrap(op,oh)
  s_il0:usize = buffer.len(input)
  s_ol0:usize = buffer.len(out)
  s_il:u64 = int.cast(s_il0) {"mode":"wrap"}
  s_ol:u64 = int.cast(s_ol0) {"mode":"wrap"}
  s_iok:bool = compare.eq(s_il,s_inlen)
  s_ook:bool = compare.eq(s_ol,s_outlen)
  s_lenok:bool = bool.and(s_iok,s_ook)
  s_ok:bool = bool.and(s_lenok,s_metaok)
  branch s_ok init(input,out,w,h,mode,ip,op,ow,oh,s_outlen) invalid()
block init(ii:readbuf,io:mutbuf,iw:u64,ih:u64,im:u64,ipitch:u64,opitch:u64,ixw:u64,ixh:u64,inlen:u64)
  i_zero:u64 = const() {"value":0}
  i_empty:bool = compare.eq(inlen,i_zero)
  branch i_empty done(inlen) row(ii,io,iw,ih,im,ipitch,opitch,ixw,ixh,i_zero,i_zero)
block row(ri:readbuf,ro:mutbuf,rw:u64,rh:u64,rm:u64,rip:u64,rop:u64,roww:u64,rowh:u64,ry:u64,rb:u64)
  r_zero:u64 = const() {"value":0}
  r_eight:u64 = const() {"value":8}
  r_128:u64 = const() {"value":128}
  r_x:u64 = int.mul.wrap(rb,r_eight)
  jump pixel(ri,ro,rw,rh,rm,rip,rop,roww,rowh,ry,rb,r_x,r_128,r_zero)
block pixel(pi:readbuf,po:mutbuf,pw:u64,ph:u64,pm:u64,pip:u64,pop:u64,pow:u64,poh:u64,py:u64,pb:u64,px:u64,pmask:u64,pv:u64)
  p_good:bool = compare.lt(px,pow)
  branch p_good project(pi,po,pw,ph,pm,pip,pop,pow,poh,py,pb,px,pmask,pv) store(pi,po,pw,ph,pm,pip,pop,pow,poh,py,pb,pv)
block project(ji:readbuf,jo:mutbuf,jw:u64,jh:u64,jm:u64,jip:u64,jop:u64,jow:u64,joh:u64,jy:u64,jb:u64,jx:u64,jmask:u64,jv:u64)
  j_zero:u64 = const() {"value":0}
  j_one:u64 = const() {"value":1}
  j_two:u64 = const() {"value":2}
  j_3:u64 = const() {"value":3}
  j_7:u64 = const() {"value":7}
  j_128:u64 = const() {"value":128}
  j_w1:u64 = int.sub.wrap(jw,j_one)
  j_h1:u64 = int.sub.wrap(jh,j_one)
  j_rev_x:u64 = int.sub.wrap(j_w1,jx)
  j_rev_y:u64 = int.sub.wrap(j_w1,jy)
  j_rh_x:u64 = int.sub.wrap(j_h1,jx)
  j_rh_y:u64 = int.sub.wrap(j_h1,jy)
  j_is90:bool = compare.eq(jm,j_zero)
  j_is270:bool = compare.eq(jm,j_two)
  j_sx0:u64 = select(j_is90,jy,j_rev_x)
  j_sx:u64 = select(j_is270,j_rev_y,j_sx0)
  j_sy0:u64 = select(j_is90,j_rh_x,j_rh_y)
  j_sy:u64 = select(j_is270,jx,j_sy0)
  j_col:u64 = int.shr.checked(j_sx,j_3)
  j_row:u64 = int.mul.wrap(j_sy,jip)
  j_idx0:u64 = int.add.wrap(j_col,j_row)
  j_idx:usize = int.cast(j_idx0) {"mode":"wrap"}
  j_byte:u8 = buffer.load(ji,j_idx)
  j_b64:u64 = int.cast(j_byte) {"mode":"wrap"}
  j_bit:u64 = bit.and(j_sx,j_7)
  j_srcmask:u64 = int.shr.checked(j_128,j_bit)
  j_flag:u64 = bit.and(j_b64,j_srcmask)
  j_yes:bool = compare.ne(j_flag,j_zero)
  j_piece:u64 = select(j_yes,jmask,j_zero)
  j_val:u64 = bit.or(jv,j_piece)
  j_next:u64 = int.add.wrap(jx,j_one)
  j_mnext:u64 = int.shr.checked(jmask,j_one)
  j_more:bool = compare.ne(j_mnext,j_zero)
  branch j_more pixel(ji,jo,jw,jh,jm,jip,jop,jow,joh,jy,jb,j_next,j_mnext,j_val) store(ji,jo,jw,jh,jm,jip,jop,jow,joh,jy,jb,j_val)
block store(ti:readbuf,to:mutbuf,tw:u64,th:u64,tm:u64,tip:u64,top:u64,tow:u64,toh:u64,ty:u64,tb:u64,tv:u64)
  t_one:u64 = const() {"value":1}
  t_zero:u64 = const() {"value":0}
  t_row:u64 = int.mul.wrap(ty,top)
  t_addr:u64 = int.add.wrap(t_row,tb)
  t_idx:usize = int.cast(t_addr) {"mode":"wrap"}
  t_out:u8 = int.cast(tv) {"mode":"wrap"}
  _ = buffer.store(to,t_idx,t_out)
  t_nextcol:u64 = int.add.wrap(tb,t_one)
  t_colmore:bool = compare.lt(t_nextcol,top)
  t_nextrow:u64 = int.add.wrap(ty,t_one)
  t_rowmore:bool = compare.lt(t_nextrow,toh)
  t_active:bool = bool.or(t_colmore,t_rowmore)
  t_selrow:u64 = select(t_colmore,ty,t_nextrow)
  t_selcol:u64 = select(t_colmore,t_nextcol,t_zero)
  t_total:u64 = int.mul.wrap(top,toh)
  branch t_active row(ti,to,tw,th,tm,tip,top,tow,toh,t_selrow,t_selcol) done(t_total)
block done(n:u64)
  ret(n)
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
