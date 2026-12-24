#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Staged ordinary immutable-reference neutral bundle protocol; not atomic single-call replacement."""
import argparse,hashlib
from pathlib import Path
from author_hia_neutral_i386_joint_pack_range_v1 import author as ranges
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_joint_pack_staged_v1.hepta'
def author():
 old=ranges().decode()
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_i386_joint_check_fixed_v1,native_hia_neutral_i386_joint_check_ops_v1,native_hia_neutral_i386_joint_copy_slices_v1)
fn native_hia_neutral_i386_joint_check_fixed_v1(input:readbuf,reference:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,reference:readbuf)
  need:usize = const() {"value":4180}
  il:usize = buffer.len(input)
  rl:usize = buffer.len(reference)
  a:bool = compare.eq(il,need)
  b:bool = compare.eq(rl,need)
  ok:bool = bool.and(a,b)
  branch ok run(input,reference) bad()
block run(ri:readbuf,rr:readbuf)
  val:u64 = call(ri,rr) {"function":"validate_fixed"}
  ret(val)
block bad()
  err:u64 = const() {"value":1}
  ret(err)
end
fn native_hia_neutral_i386_joint_check_ops_v1(input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf)
  need:usize = const() {"value":4180}
  il:usize = buffer.len(input)
  ok:bool = compare.eq(il,need)
  branch ok ops(input) bad()
'''
 a=old.index('block ops(');b=old.index('block pack(',a);ops=old[a:b]
 ops=ops.replace('block ops(ci:readbuf,co:mutbuf)','block ops(ci:readbuf)').replace('binary(ci,co)','binary(ci)').replace('block binary(bi:readbuf,bo:mutbuf)','block binary(bi:readbuf)').replace('chains(bi,bo)','chains(bi)').replace('block chains(chi:readbuf,cho:mutbuf)','block chains(chi:readbuf)').replace('  rz:u64 = const() {"value":0}\n  rok:bool = compare.eq(rall,rz)\n  branch rok pack(chi,cho) bad()','  ret(rall)')
 s+=ops+'''block bad()
  err:u64 = const() {"value":1}
  ret(err)
end
fn native_hia_neutral_i386_joint_copy_slices_v1(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  need:usize = const() {"value":4180}
  packed:usize = const() {"value":614}
  il:usize = buffer.len(input)
  ol:usize = buffer.len(out)
  a:bool = compare.eq(il,need)
  b:bool = compare.eq(ol,packed)
  ok:bool = bool.and(a,b)
  branch ok pack(input,out) bad()
'''
 a=old.index('block pack(');b=old.index('fn validate_fixed(',a);s+=old[a:b]+old[b:]
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
