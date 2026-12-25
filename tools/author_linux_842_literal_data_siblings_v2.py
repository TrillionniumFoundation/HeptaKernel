#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate anonymous local metadata planning, read projection and write projection siblings."""
import argparse,hashlib
from pathlib import Path
from author_linux_842_literal_data_supplied_plan_v1 import S as PRIOR_PLAN
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
HEAD='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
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
  branch s_ok prepare(input,out,scratch) invalid()
block prepare(pi:readbuf,po:mutbuf,ps:mutbuf)
  meta:u64 = call(ps) {"function":"read_meta"}
  result:u64 = call(meta) {"function":"plan"}
  flag:u64 = const() {"value":72057594037927936}
  zero:u64 = const() {"value":0}
  flagbit:u64 = bit.and(result,flag)
  good:bool = compare.ne(flagbit,zero)
  branch good project(pi,po,ps,result) done(result)
block project(ri:readbuf,ro:mutbuf,rs:mutbuf,rr:u64)
  value:u64 = call(ri,rr) {"function":"read_project"}
  stored:u64 = call(ro,rs,rr,value) {"function":"write_project"}
  mask:u64 = const() {"value":72057594037927935}
  packed:u64 = bit.and(rr,mask)
  ret(packed)
block done(r:u64)
  ret(r)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn read_meta(scratch:mutbuf) -> (u64) effects(read,trap) entry(start)
block start(scratch:mutbuf)
  zero:u64 = const() {"value":0}
  jump loop(scratch,zero,zero)
block loop(rs:mutbuf,rj:u64,rv:u64)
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
  branch r_more loop(rs,r_next,r_nextval) done(r_nextval)
block done(v:u64)
  ret(v)
end
fn read_project(input:readbuf,meta:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,meta:u64)
  e0:u64 = const() {"value":0}
  e1:u64 = const() {"value":1}
  e8:u64 = const() {"value":8}
  e16:u64 = const() {"value":16}
  e255:u64 = const() {"value":255}
  e_nr:u64 = int.shr.checked(meta,e8)
  en:u64 = bit.and(e_nr,e255)
  e_br:u64 = int.shr.checked(meta,e16)
  eb:u64 = bit.and(e_br,e255)
  e_nz:bool = compare.ne(eb,e0)
  e_extra:u64 = select(e_nz,e1,e0)
  e_need:u64 = int.add.wrap(en,e_extra)
  jump read_bytes(input,en,eb,e_need,e0,e0)
block read_bytes(vi:readbuf,vn:u64,vb:u64,vneed:u64,vj:u64,vv:u64)
  v1:u64 = const() {"value":1}
  v8:u64 = const() {"value":8}
  v_idx:usize = int.cast(vj) {"mode":"wrap"}
  v_b:u8 = buffer.load(vi,v_idx)
  v_b64:u64 = int.cast(v_b) {"mode":"wrap"}
  v_shift:u64 = int.shl.checked(vv,v8)
  v_word:u64 = bit.or(v_shift,v_b64)
  v_next:u64 = int.add.wrap(vj,v1)
  v_more:bool = compare.lt(v_next,vneed)
  branch v_more read_bytes(vi,vn,vb,vneed,v_next,v_word) extract(vn,vb,vneed,v_word)
block extract(xn:u64,xb:u64,xneed:u64,xv:u64)
  x1:u64 = const() {"value":1}
  x8:u64 = const() {"value":8}
  x63:u64 = const() {"value":63}
  x64:u64 = const() {"value":64}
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
  ret(x_value)
end
fn write_project(out:mutbuf,scratch:mutbuf,meta:u64,value:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,scratch:mutbuf,meta:u64,value:u64)
  x0:u64 = const() {"value":0}
  x32:u64 = const() {"value":32}
  x255:u64 = const() {"value":255}
  x_pos0:u64 = int.shr.checked(meta,x32)
  x_pos:u64 = bit.and(x_pos0,x255)
  jump write_bytes(out,scratch,x_pos,value,x0)
block write_bytes(wo:mutbuf,ws:mutbuf,wn:u64,wv:u64,wi:u64)
  w8:u64 = const() {"value":8}
  wshift:u64 = int.mul.wrap(wi,w8)
  wval:u64 = int.shr.checked(wv,wshift)
  wbyte:u8 = int.cast(wval) {"mode":"wrap"}
  widx:usize = int.cast(wi) {"mode":"wrap"}
  _ = buffer.store(ws,widx,wbyte)
  w_write:bool = compare.lt(wi,wn)
  branch w_write write_out(wo,ws,wn,wv,wi) advance(wo,ws,wn,wv,wi)
block write_out(po:mutbuf,ps:mutbuf,pn:u64,pv:u64,pi:u64)
  p1:u64 = const() {"value":1}
  p8:u64 = const() {"value":8}
  p_last:u64 = int.sub.wrap(pn,p1)
  p_rev:u64 = int.sub.wrap(p_last,pi)
  p_shift:u64 = int.mul.wrap(p_rev,p8)
  p_val:u64 = int.shr.checked(pv,p_shift)
  p_byte:u8 = int.cast(p_val) {"mode":"wrap"}
  p_idx:usize = int.cast(pi) {"mode":"wrap"}
  _ = buffer.store(po,p_idx,p_byte)
  jump advance(po,ps,pn,pv,pi)
block advance(jo:mutbuf,js:mutbuf,jn:u64,jv:u64,ji:u64)
  j_1:u64 = const() {"value":1}
  j_8:u64 = const() {"value":8}
  j_next:u64 = int.add.wrap(ji,j_1)
  j_more:bool = compare.lt(j_next,j_8)
  branch j_more write_bytes(jo,js,jn,jv,j_next) done()
block done()
  zero:u64 = const() {"value":0}
  ret(zero)
end
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=PRIOR_PLAN;assert sha(s.encode())=='62fd598f5d90cff4e93cf32e0b8a6d3279ef35313f54707c402cda4df858104e';out=HEAD+s[s.index('fn plan('):];path=R/'src/linux_842_literal_data_siblings_v2.hepta'
 if a.check:assert path.read_text()==out
 else:path.write_text(out)
 print(sha(out.encode()))
if __name__=='__main__':main()
