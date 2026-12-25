#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Symbolic two-record Dhrystone benchmark values, no actual pointer or kernel state."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_dhry_supplied_record_projection_v1.hepta'
def generate():
 proc8=(R/'src/linux_dhry_supplied_proc8_v1.hepta').read_bytes();assert hashlib.sha256(proc8).hexdigest()=='fe63baaab7aecceb979984a5dd7cff24557137d906217cfcf3b1b8de2b55f3b1'
 helper=proc8[proc8.index(b'fn read32('):].decode()
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_dhry_proc3_supplied_peer_v1,native_linux_dhry_proc1_supplied_two_records_v1)
import native_linux_dhry_proc6_supplied_v1(u64,i64) -> (u64) effects(trap)
import native_linux_dhry_proc7_supplied_v1(i64,i64) -> (u64) effects(trap)
fn native_linux_dhry_proc3_supplied_peer_v1(peer:u64,glob:i64) -> (u64) effects(trap) entry(start)
block start(peer:u64,glob:i64)
  one:u64 = const() {"value":1}
  ten:i64 = const() {"value":10}
  sh:u64 = const() {"value":32}
  bad:u64 = const() {"value":9223372036854775808}
  actual:u64 = call(ten,glob) {"function":"native_linux_dhry_proc7_supplied_v1"}
  valid_value:bool = compare.ne(actual,bad)
  valid_peer:bool = compare.eq(peer,one)
  valid:bool = bool.and(valid_value,valid_peer)
  shifted:u64 = int.shl.checked(actual,sh)
  packed:u64 = bit.or(shifted,one)
  out:u64 = select(valid,packed,bad)
  ret(out)
end
fn native_linux_dhry_proc1_supplied_two_records_v1(output:mutbuf,glob:i64) -> (u64) effects(read,write,trap) entry(start)
block start(output:mutbuf,glob:i64)
  ninetyfour:usize = const() {"value":94}
  length:usize = buffer.len(output)
  valid:bool = compare.eq(length,ninetyfour)
  branch valid inspect(output,glob) invalid()
block inspect(i_output:mutbuf,i_glob:i64)
  off0:usize = const() {"value":0}
  off4:usize = const() {"value":4}
  off8:usize = const() {"value":8}
  off47:usize = const() {"value":47}
  off51:usize = const() {"value":51}
  off55:usize = const() {"value":55}
  one:u32 = const() {"value":1}
  zero:u32 = const() {"value":0}
  four:u32 = const() {"value":4}
  b:readbuf = borrow.read(i_output)
  ap:u32 = call(b,off0) {"function":"read32"}
  ad:u32 = call(b,off4) {"function":"read32"}
  ae:u32 = call(b,off8) {"function":"read32"}
  bp:u32 = call(b,off47) {"function":"read32"}
  bd:u32 = call(b,off51) {"function":"read32"}
  be:u32 = call(b,off55) {"function":"read32"}
  _ = loan.end(b)
  av:bool = compare.eq(ap,one)
  adv:bool = compare.eq(ad,zero)
  aev:bool = compare.le(ae,four)
  bv:bool = compare.le(bp,one)
  bdv:bool = compare.eq(bd,zero)
  bev:bool = compare.le(be,four)
  aa:bool = bool.and(av,adv)
  aok:bool = bool.and(aa,aev)
  bb:bool = bool.and(bv,bdv)
  bok:bool = bool.and(bb,bev)
  ok:bool = bool.and(aok,bok)
  enum:u64 = int.cast(ae) {"mode":"wrap"}
  branch ok compute(i_output,i_glob,enum) invalid()
block compute(c_output:mutbuf,c_glob:i64,c_enum:u64)
  one64:u64 = const() {"value":1}
  six:i64 = const() {"value":6}
  ten:i64 = const() {"value":10}
  bad2:u64 = const() {"value":9223372036854775808}
  peer_and_int:u64 = call(one64,c_glob) {"function":"native_linux_dhry_proc3_supplied_peer_v1"}
  new_enum:u64 = call(c_enum,c_glob) {"function":"native_linux_dhry_proc6_supplied_v1"}
  new_int:u64 = call(six,ten) {"function":"native_linux_dhry_proc7_supplied_v1"}
  pok:bool = compare.ne(peer_and_int,bad2)
  eok:bool = compare.ne(new_enum,bad2)
  iok:bool = compare.ne(new_int,bad2)
  pe:bool = bool.and(pok,eok)
  valid2:bool = bool.and(pe,iok)
  branch valid2 write(c_output,peer_and_int,new_enum,new_int) invalid()
block write(w_output:mutbuf,w_peer_and_int:u64,w_enum:u64,w_int:u64)
  sh:w64 = const() {"value":32}
  ai0:u64 = int.shr.checked(w_peer_and_int,sh)
  ai:u32 = int.cast(ai0) {"mode":"wrap"}
  peer:u32 = int.cast(w_peer_and_int) {"mode":"wrap"}
  en:u32 = int.cast(w_enum) {"mode":"wrap"}
  bi:u32 = int.cast(w_int) {"mode":"wrap"}
  z:u32 = const() {"value":0}
  a12:usize = const() {"value":12}
  b0:usize = const() {"value":47}
  b4:usize = const() {"value":51}
  b8:usize = const() {"value":55}
  b12:usize = const() {"value":59}
  i0:usize = const() {"value":0}
  _ = call(w_output,a12,ai) {"function":"store32"}
  _ = call(w_output,b0,peer) {"function":"store32"}
  _ = call(w_output,b4,z) {"function":"store32"}
  _ = call(w_output,b8,en) {"function":"store32"}
  _ = call(w_output,b12,bi) {"function":"store32"}
  jump copy(w_output,i0)
block copy(cp_output:mutbuf,cp_i:usize)
  cap:usize = const() {"value":31}
  more:bool = compare.lt(cp_i,cap)
  branch more char(cp_output,cp_i) done()
block char(ch_output:mutbuf,ch_i:usize)
  a16:usize = const() {"value":16}
  b16:usize = const() {"value":63}
  plus:usize = const() {"value":1}
  xa:usize = int.add.wrap(a16,ch_i)
  xb:usize = int.add.wrap(b16,ch_i)
  read:readbuf = borrow.read(ch_output)
  c:u8 = buffer.load(read,xa)
  _ = loan.end(read)
  _ = buffer.store(ch_output,xb,c)
  next:usize = int.add.wrap(ch_i,plus)
  jump copy(ch_output,next)
block done()
  good:u64 = const() {"value":0}
  ret(good)
block invalid()
  fail:u64 = const() {"value":9223372036854775808}
  ret(fail)
end
'''.replace('sh:w64','sh:u64')
 return (s+helper).encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=generate()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
