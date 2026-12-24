#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary LZ4 raw numeric size expression; never actual allocation."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/linux_lz4_bound_supplied_v1.hepta'
S='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_lz4_compress_bound_supplied_v1)
fn native_linux_lz4_compress_bound_supplied_v1(size:u64,width:u64) -> (u64) effects(trap) entry(start)
block start(size:u64,width:u64)
  w32:u64 = const() {"value":32}
  w64:u64 = const() {"value":64}
  max:u64 = const() {"value":4294967295}
  limit:u64 = const() {"value":2113929216}
  divisor:u64 = const() {"value":255}
  sixteen:u64 = const() {"value":16}
  zero:u64 = const() {"value":0}
  bad:u64 = const() {"value":9223372036854775808}
  is32:bool = compare.eq(width,w32)
  is64:bool = compare.eq(width,w64)
  fit:bool = compare.le(size,max)
  valid32:bool = bool.and(is32,fit)
  valid:bool = bool.or(valid32,is64)
  raw:u64 = bit.and(size,max)
  admitted:bool = compare.le(raw,limit)
  quotient:u64 = int.div.checked(size,divisor)
  base:u64 = int.add.wrap(size,quotient)
  value:u64 = int.add.wrap(base,sixteen)
  out32:u64 = bit.and(value,max)
  result:u64 = select(admitted,out32,zero)
  output:u64 = select(valid,result,bad)
  ret(output)
end
'''
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=S.encode()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
