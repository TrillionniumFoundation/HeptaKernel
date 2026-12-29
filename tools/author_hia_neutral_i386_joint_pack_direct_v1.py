#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Root directly calls the neutral fixed ranges, eliminates one validation frame."""
import argparse,hashlib
from pathlib import Path
from author_hia_neutral_i386_joint_pack_range_v1 import author as ranges
from author_hia_neutral_i386_joint_pack_v1 import RANGES
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_joint_pack_direct_v1.hepta'
def author():
 s=ranges().decode().replace('native_hia_neutral_i386_joint_pack_range_v1','native_hia_neutral_i386_joint_pack_direct_v1')
 intervals=[];at=28
 for lo,hi in RANGES:intervals.append((at,lo));at=hi
 intervals.append((at,4180))
 a=s.index('block validate(');b=s.index('block ops(',a)
 t='block validate(vi:readbuf,vr:readbuf,vo:mutbuf)\n'
 for i,(lo,hi) in enumerate(intervals):
  t+=f'  flo{i}:u64 = const() {{"value":{lo}}}\n  fhi{i}:u64 = const() {{"value":{hi}}}\n  fr{i}:u64 = call(vi,vr,flo{i},fhi{i}) {{"function":"check_range"}}\n'
  if i:t+=f'  fall{i}:u64 = bit.or(fr{i},'+('fr0' if i==1 else f'fall{i-1}')+')\n'
 t+=f'  zero:u64 = const() {{"value":0}}\n  match:bool = compare.eq(fall{len(intervals)-1},zero)\n  branch match ops(vi,vo) bad()\n'
 s=s[:a]+t+s[b:]
 a=s.index('fn validate_fixed(');b=s.index('fn check_range(',a);return (s[:a]+s[b:]).encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
