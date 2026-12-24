#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original 842 ordinary literal bit extraction and big-endian copied-value projection."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_842_literal_data_supplied_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_842_literal_data_supplied_v1)
import native_linux_842_next_bits_supplied_v1(readbuf,mutbuf,u64) -> (u64) effects(read,write,trap)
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
  branch s_ok read(input,out,scratch) invalid()
block read(ri:readbuf,ro:mutbuf,rs:mutbuf)
  r0:usize = const() {"value":0}
  r1:usize = const() {"value":1}
  r2:usize = const() {"value":2}
  r3:usize = const() {"value":3}
  r4:usize = const() {"value":4}
  r5:usize = const() {"value":5}
  r6:usize = const() {"value":6}
  r7:usize = const() {"value":7}
  rn:u8 = buffer.load(rs,r0)
  rb:u8 = buffer.load(rs,r1)
  ril:u8 = buffer.load(rs,r2)
  rol:u8 = buffer.load(rs,r3)
  rh4:u8 = buffer.load(rs,r4)
  rh5:u8 = buffer.load(rs,r5)
  rh6:u8 = buffer.load(rs,r6)
  rh7:u8 = buffer.load(rs,r7)
  rh45:u8 = bit.or(rh4,rh5)
  rh67:u8 = bit.or(rh6,rh7)
  rh:u8 = bit.or(rh45,rh67)
  rz:u8 = const() {"value":0}
  rmaxbit:u8 = const() {"value":7}
  rmaxlen:u8 = const() {"value":8}
  r_hok:bool = compare.eq(rh,rz)
  r_nok:bool = compare.ne(rn,rz)
  r_bok:bool = compare.le(rb,rmaxbit)
  r_iok:bool = compare.le(ril,rmaxlen)
  r_ook:bool = compare.le(rol,rmaxlen)
  r_v1:bool = bool.and(r_hok,r_nok)
  r_v2:bool = bool.and(r_bok,r_iok)
  r_v3:bool = bool.and(r_v1,r_v2)
  r_ok:bool = bool.and(r_v3,r_ook)
  n:u64 = int.cast(rn) {"mode":"wrap"}
  bit:u64 = int.cast(rb) {"mode":"wrap"}
  ilen:u64 = int.cast(ril) {"mode":"wrap"}
  olen:u64 = int.cast(rol) {"mode":"wrap"}
  branch r_ok capacity(ri,ro,rs,n,bit,ilen,olen) invalid()
block capacity(ci:readbuf,co:mutbuf,cs:mutbuf,cn:u64,cb:u64,cl:u64,cc:u64)
  c_16:u64 = const() {"value":16}
  c_24:u64 = const() {"value":24}
  c_40:u64 = const() {"value":40}
  c_228:u64 = const() {"value":228}
  c_b:u64 = int.shl.checked(cb,c_16)
  c_l:u64 = int.shl.checked(cl,c_24)
  c_o:u64 = int.shl.checked(cc,c_40)
  c_bl:u64 = bit.or(c_b,c_l)
  c_state:u64 = bit.or(c_bl,c_o)
  c_error:u64 = bit.or(c_state,c_228)
  c_fit:bool = compare.le(cn,cc)
  branch c_fit extract(ci,co,cs,cn,cb,cl,cc) done(c_error)
block extract(ei:readbuf,eo:mutbuf,es:mutbuf,en:u64,eb:u64,el:u64,ec:u64)
  e8:u64 = const() {"value":8}
  e16:u64 = const() {"value":16}
  e40:u64 = const() {"value":40}
  e255:u64 = const() {"value":255}
  e0:u64 = const() {"value":0}
  e_bits:u64 = int.mul.wrap(en,e8)
  e_b:u64 = int.shl.checked(eb,e8)
  e_l:u64 = int.shl.checked(el,e16)
  e_bl:u64 = bit.or(e_b,e_l)
  e_meta:u64 = bit.or(e_bl,e_bits)
  e_res:u64 = call(ei,es,e_meta) {"function":"native_linux_842_next_bits_supplied_v1"}
  e_status:u64 = bit.and(e_res,e255)
  e_fail:bool = compare.ne(e_status,e0)
  e_out:u64 = int.shl.checked(ec,e40)
  e_err:u64 = bit.or(e_res,e_out)
  branch e_fail done(e_err) select_width(eo,es,en,ec,e_res,e_err)
block select_width(wo:mutbuf,ws:mutbuf,wn:u64,wc:u64,wr:u64,we:u64)
  w2:u64 = const() {"value":2}
  w4:u64 = const() {"value":4}
  w8:u64 = const() {"value":8}
  w0:u64 = const() {"value":0}
  w234:u64 = const() {"value":234}
  w2ok:bool = compare.eq(wn,w2)
  w4ok:bool = compare.eq(wn,w4)
  w8ok:bool = compare.eq(wn,w8)
  w24:bool = bool.or(w2ok,w4ok)
  w_ok:bool = bool.or(w24,w8ok)
  w_err:u64 = bit.or(we,w234)
  branch w_ok copy(wo,ws,wn,wc,wr,w0) done(w_err)
block copy(po:mutbuf,ps:mutbuf,pn:u64,pc:u64,pr:u64,pi:u64)
  p_one:u64 = const() {"value":1}
  p_last:u64 = int.sub.wrap(pn,p_one)
  p_rev:u64 = int.sub.wrap(p_last,pi)
  p_sidx:usize = int.cast(p_rev) {"mode":"wrap"}
  p_didx:usize = int.cast(pi) {"mode":"wrap"}
  p_byte:u8 = buffer.load(ps,p_sidx)
  _ = buffer.store(po,p_didx,p_byte)
  p_next:u64 = int.add.wrap(pi,p_one)
  p_more:bool = compare.lt(p_next,pn)
  branch p_more copy(po,ps,pn,pc,pr,p_next) finish(pn,pc,pr)
block finish(fn_:u64,fc:u64,fr:u64)
  f32:u64 = const() {"value":32}
  f40:u64 = const() {"value":40}
  f_left:u64 = int.sub.wrap(fc,fn_)
  f_pos:u64 = int.shl.checked(fn_,f32)
  f_olen:u64 = int.shl.checked(f_left,f40)
  f_final0:u64 = bit.or(fr,f_pos)
  f_final:u64 = bit.or(f_final0,f_olen)
  ret(f_final)
block done(result:u64)
  ret(result)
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
