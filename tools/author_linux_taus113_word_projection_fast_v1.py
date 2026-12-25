#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import argparse,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def gen(old,initial=False):
 assert hashlib.sha256(old).hexdigest()=="9addceffbc9ca4f389397c605b17639ee4f65fde009e9440563ae7d12fb2bd01"
 s=old.decode();a=s.index("  zero:usize = const()",s.index("fn word_bytes("));b=s.index("block loop(",a)
 new='''  four:usize = const() {"value":4}
  full:bool = compare.eq(n,four)
  branch full fixed(output,offset,word,order) tail(output,offset,word,n,order)
block tail(t_output:mutbuf,t_offset:usize,t_word:u32,t_n:usize,t_order:u64)
  zero:usize = const() {"value":0}
  jump loop(t_output,t_offset,t_word,t_n,t_order,zero)
block fixed(f_output:mutbuf,f_offset:usize,f_word:u32,f_order:u64)
  be:u64 = const() {"value":1}
  big:bool = compare.eq(f_order,be)
  s0:u32 = const() {"value":0}
  s8:u32 = const() {"value":8}
  s16:u32 = const() {"value":16}
  s24:u32 = const() {"value":24}
'''
 for i,(le,be) in enumerate(((0,24),(8,16),(16,8),(24,0))):
  new+=f'''  shift{i}:u32 = select(big,s{be},s{le})
  part{i}:u32 = int.shr.checked(f_word,shift{i})
  byte{i}:u8 = int.cast(part{i}) {{"mode":"wrap"}}
'''
  if i:
   new+=f'''  off{i}:usize = const() {{"value":{i}}}
  at{i}:usize = int.add.wrap(f_offset,off{i})
  _ = buffer.store(f_output,at{i},byte{i})
'''
  else:new+="  _ = buffer.store(f_output,f_offset,byte0)\n"
 new+="  ret()\n"
 if not initial:new=new.replace("  be:u64","  f_be:u64").replace("  big:bool","  f_big:bool").replace("compare.eq(f_order,be)","compare.eq(f_order,f_be)").replace("select(big,","select(f_big,")
 result=(s[:a]+new+s[b:]).encode()
 assert result.split(b"fn word_bytes(")[0]==old.split(b"fn word_bytes(")[0]
 assert result.split(b"block loop(l_output:mutbuf,")[1]==old.split(b"block loop(l_output:mutbuf,")[1]
 return result
def main():
 p=argparse.ArgumentParser();p.add_argument("--old",type=Path,default=ROOT/"src/linux_taus113_supplied_bytes_v1.hepta");p.add_argument("--output",type=Path,default=ROOT/"src/linux_taus113_word_projection_fast_v1.hepta");p.add_argument("--check",action="store_true");p.add_argument("--initial-collision",action="store_true");a=p.parse_args();b=gen(a.old.read_bytes(),a.initial_collision)
 if a.check:assert a.output.read_bytes()==b
 else:a.output.write_bytes(b)
if __name__=="__main__":main()
