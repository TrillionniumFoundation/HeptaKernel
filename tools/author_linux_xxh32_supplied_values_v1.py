#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary noncryptographic XXH32 of explicit copied bytes and seed."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_xxh32_supplied_values_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_xxh32_supplied_values_v1)
fn native_linux_xxh32_supplied_values_v1(input:readbuf,seed:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,seed:u64)
  cap:u64 = const() {"value":4096}
  max:u64 = const() {"value":4294967295}
  len0:usize = buffer.len(input)
  len:u64 = int.cast(len0) {"mode":"wrap"}
  lok:bool = compare.le(len,cap)
  sok:bool = compare.le(seed,max)
  ok:bool = bool.and(lok,sok)
  branch ok choose(input,len,seed) invalid()
block choose(c_input:readbuf,c_len:u64,c_seed:u64)
  sixteen:u64 = const() {"value":16}
  s32:u32 = int.cast(c_seed) {"mode":"wrap"}
  more:bool = compare.ge(c_len,sixteen)
  branch more longpath(c_input,c_len,s32) shortpath(c_input,c_len,s32)
block longpath(l_input:readbuf,l_len:u64,l_seed:u32)
  h:u32 = call(l_input,l_len,l_seed) {"function":"long_state"}
  mask:u64 = const() {"value":18446744073709551600}
  consumed:u64 = bit.and(l_len,mask)
  jump tail(l_input,l_len,consumed,h)
block shortpath(s_input:readbuf,s_len:u64,s_seed:u32)
  p5:u32 = const() {"value":374761393}
  h0:u32 = int.add.wrap(s_seed,p5)
  zero:u64 = const() {"value":0}
  jump tail(s_input,s_len,zero,h0)
block tail(t_input:readbuf,t_len:u64,t_idx:u64,t_h:u32)
  length32:u32 = int.cast(t_len) {"mode":"wrap"}
  withlen:u32 = int.add.wrap(t_h,length32)
  out:u32 = call(t_input,t_len,t_idx,withlen) {"function":"tail_finish"}
  wide:u64 = int.cast(out) {"mode":"wrap"}
  ret(wide)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn long_state(input:readbuf,len:u64,seed:u32) -> (u32) effects(read,trap) entry(start)
block start(input:readbuf,len:u64,seed:u32)
  p1:u32 = const() {"value":2654435761}
  p2:u32 = const() {"value":2246822519}
  z:u64 = const() {"value":0}
  sum:u32 = int.add.wrap(seed,p2)
  v1:u32 = int.add.wrap(sum,p1)
  v4:u32 = int.sub.wrap(seed,p1)
  jump loop(input,len,z,v1,sum,seed,v4)
block loop(l_input:readbuf,l_len:u64,l_i:u64,l_v1:u32,l_v2:u32,l_v3:u32,l_v4:u32)
  sixteen:u64 = const() {"value":16}
  left:u64 = int.sub.wrap(l_len,l_i)
  more:bool = compare.ge(left,sixteen)
  branch more quad(l_input,l_len,l_i,l_v1,l_v2,l_v3,l_v4) combine(l_v1,l_v2,l_v3,l_v4)
block quad(q_input:readbuf,q_len:u64,q_i:u64,q_v1:u32,q_v2:u32,q_v3:u32,q_v4:u32)
  four:u64 = const() {"value":4}
  eight:u64 = const() {"value":8}
  twelve:u64 = const() {"value":12}
  sixteenq:u64 = const() {"value":16}
  i1:u64 = int.add.wrap(q_i,four)
  i2:u64 = int.add.wrap(q_i,eight)
  i3:u64 = int.add.wrap(q_i,twelve)
  w0:u32 = call(q_input,q_i) {"function":"load_le32"}
  w1:u32 = call(q_input,i1) {"function":"load_le32"}
  w2:u32 = call(q_input,i2) {"function":"load_le32"}
  w3:u32 = call(q_input,i3) {"function":"load_le32"}
  r0:u32 = call(q_v1,w0) {"function":"round32"}
  r1:u32 = call(q_v2,w1) {"function":"round32"}
  r2:u32 = call(q_v3,w2) {"function":"round32"}
  r3:u32 = call(q_v4,w3) {"function":"round32"}
  next:u64 = int.add.wrap(q_i,sixteenq)
  jump loop(q_input,q_len,next,r0,r1,r2,r3)
block combine(c_v1:u32,c_v2:u32,c_v3:u32,c_v4:u32)
  one:u32 = const() {"value":1}
  seven:u32 = const() {"value":7}
  twelve32:u32 = const() {"value":12}
  eighteen:u32 = const() {"value":18}
  c1:u32 = call(c_v1,one) {"function":"rot32"}
  c2:u32 = call(c_v2,seven) {"function":"rot32"}
  c3:u32 = call(c_v3,twelve32) {"function":"rot32"}
  c4:u32 = call(c_v4,eighteen) {"function":"rot32"}
  leftsum:u32 = int.add.wrap(c1,c2)
  rightsum:u32 = int.add.wrap(c3,c4)
  combined:u32 = int.add.wrap(leftsum,rightsum)
  ret(combined)
end
fn round32(seed:u32,val:u32) -> (u32) effects(trap) entry(start)
block start(seed:u32,val:u32)
  p1:u32 = const() {"value":2654435761}
  p2:u32 = const() {"value":2246822519}
  thirteen:u32 = const() {"value":13}
  word:u32 = int.mul.wrap(val,p2)
  sum:u32 = int.add.wrap(seed,word)
  r:u32 = call(sum,thirteen) {"function":"rot32"}
  out:u32 = int.mul.wrap(r,p1)
  ret(out)
end
fn rot32(x:u32,n:u32) -> (u32) effects(trap) entry(start)
block start(x:u32,n:u32)
  thirtytwo:u32 = const() {"value":32}
  rem:u32 = int.sub.wrap(thirtytwo,n)
  l:u32 = int.shl.checked(x,n)
  r:u32 = int.shr.checked(x,rem)
  out:u32 = bit.or(l,r)
  ret(out)
end
fn tail_finish(input:readbuf,len:u64,at:u64,h:u32) -> (u32) effects(read,trap) entry(start)
block start(input:readbuf,len:u64,at:u64,h:u32)
  jump word(input,len,at,h)
block word(w_input:readbuf,w_len:u64,w_i:u64,w_h:u32)
  four:u64 = const() {"value":4}
  rem:u64 = int.sub.wrap(w_len,w_i)
  full:bool = compare.ge(rem,four)
  branch full worddo(w_input,w_len,w_i,w_h) byte(w_input,w_len,w_i,w_h)
block worddo(a_input:readbuf,a_len:u64,a_i:u64,a_h:u32)
  p3:u32 = const() {"value":3266489917}
  p4:u32 = const() {"value":668265263}
  seventeen:u32 = const() {"value":17}
  four2:u64 = const() {"value":4}
  v:u32 = call(a_input,a_i) {"function":"load_le32"}
  prod:u32 = int.mul.wrap(v,p3)
  sum:u32 = int.add.wrap(a_h,prod)
  rot:u32 = call(sum,seventeen) {"function":"rot32"}
  next_h:u32 = int.mul.wrap(rot,p4)
  next_i:u64 = int.add.wrap(a_i,four2)
  jump word(a_input,a_len,next_i,next_h)
block byte(b_input:readbuf,b_len:u64,b_i:u64,b_h:u32)
  more:bool = compare.lt(b_i,b_len)
  branch more bytedo(b_input,b_len,b_i,b_h) avalanche(b_h)
block bytedo(d_input:readbuf,d_len:u64,d_i:u64,d_h:u32)
  p5:u32 = const() {"value":374761393}
  p1:u32 = const() {"value":2654435761}
  eleven:u32 = const() {"value":11}
  one:u64 = const() {"value":1}
  index:usize = int.cast(d_i) {"mode":"wrap"}
  x8:u8 = buffer.load(d_input,index)
  x:u32 = int.cast(x8) {"mode":"wrap"}
  dprod:u32 = int.mul.wrap(x,p5)
  dsum:u32 = int.add.wrap(d_h,dprod)
  drot:u32 = call(dsum,eleven) {"function":"rot32"}
  dn:u32 = int.mul.wrap(drot,p1)
  di:u64 = int.add.wrap(d_i,one)
  jump byte(d_input,d_len,di,dn)
block avalanche(a32:u32)
  fifteen:u32 = const() {"value":15}
  thirteen:u32 = const() {"value":13}
  sixteen:u32 = const() {"value":16}
  p2:u32 = const() {"value":2246822519}
  ap3:u32 = const() {"value":3266489917}
  a1:u32 = int.shr.checked(a32,fifteen)
  b1:u32 = bit.xor(a32,a1)
  c1:u32 = int.mul.wrap(b1,p2)
  a2:u32 = int.shr.checked(c1,thirteen)
  b2:u32 = bit.xor(c1,a2)
  c2:u32 = int.mul.wrap(b2,ap3)
  a3:u32 = int.shr.checked(c2,sixteen)
  result:u32 = bit.xor(c2,a3)
  ret(result)
end
'''
def generate():
 out=[S.rstrip(),'fn load_le32(input:readbuf,base:u64) -> (u32) effects(read,trap) entry(start)','block start(input:readbuf,base:u64)']
 for i in range(4):
  out.extend([f'  i{i}:u64 = const() {{"value":{i}}}',f'  s{i}:u32 = const() {{"value":{8*i}}}',f'  at{i}:u64 = int.add.wrap(base,i{i})',f'  idx{i}:usize = int.cast(at{i}) {{"mode":"wrap"}}',f'  b{i}:u8 = buffer.load(input,idx{i})',f'  u{i}:u32 = int.cast(b{i}) {{"mode":"wrap"}}',f'  word{i}:u32 = int.shl.checked(u{i},s{i})'])
 out+=['  lo:u32 = bit.or(word0,word1)','  hi:u32 = bit.or(word2,word3)','  res:u32 = bit.or(lo,hi)','  ret(res)','end'];return ('\n'.join(out)+'\n').encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=generate()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
