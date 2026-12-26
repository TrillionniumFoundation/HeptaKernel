#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Contiguous fixed ranges eliminate per-byte skip calls and preserve exact neutral shape comparison."""
import argparse,hashlib
from pathlib import Path
from author_hia_neutral_i386_joint_pack_compact_v1 import author as compact
from author_hia_neutral_i386_joint_pack_v1 import RANGES
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_joint_pack_range_v1.hepta'
def author():
 s=compact().decode().replace('native_hia_neutral_i386_joint_pack_compact_v1','native_hia_neutral_i386_joint_pack_range_v1')
 intervals=[];at=28
 for lo,hi in RANGES:
  assert at<lo;intervals.append((at,lo));at=hi
 intervals.append((at,4180))
 a=s.index('fn validate_fixed(');b=s.index('fn check_binary(',a)
 t='fn validate_fixed(input:readbuf,reference:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,reference:readbuf)\n'
 for i,(lo,hi) in enumerate(intervals):
  t+=f'  lo{i}:u64 = const() {{"value":{lo}}}\n  hi{i}:u64 = const() {{"value":{hi}}}\n  r{i}:u64 = call(input,reference,lo{i},hi{i}) {{"function":"check_range"}}\n'
  if i:t+=f'  all{i}:u64 = bit.or(r{i},'+('r0' if i==1 else f'all{i-1}')+')\n'
 t+=f'  ret(all{len(intervals)-1})\nend\n'
 t+='''fn check_range(input:readbuf,reference:readbuf,lo:u64,hi:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,reference:readbuf,lo:u64,hi:u64)
  jump loop(input,reference,lo,hi)
block loop(li:readbuf,lr:readbuf,lj:u64,le:u64)
  idx:usize = int.cast(lj) {"mode":"wrap"}
  a:u8 = buffer.load(li,idx)
  b:u8 = buffer.load(lr,idx)
  eq:bool = compare.eq(a,b)
  branch eq advance(li,lr,lj,le) bad()
block advance(ai:readbuf,ar:readbuf,aj:u64,ae:u64)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(aj,one)
  more:bool = compare.lt(next,ae)
  branch more loop(ai,ar,next,ae) good()
block good()
  z:u64 = const() {"value":0}
  ret(z)
block bad()
  e:u64 = const() {"value":1}
  ret(e)
end
'''
 return (s[:a]+t+s[b:]).encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
