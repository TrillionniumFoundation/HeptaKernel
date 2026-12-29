#!/usr/bin/env python3
"""Fixed anonymous CRC4 nibble recurrence, four columns, original preflight."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/"src/linux_crc4_nibble_v2.hepta"
OLD="d44f39f178322e3f296c38301029a03ce9fd4010dffb83e2058ced8503dc2ea3"
def column(v):
 for _ in range(4):v=((v<<1)&15)^(7 if v&8 else 0)
 return v
def author(raw):
 assert hashlib.sha256(raw).hexdigest()==OLD
 old=raw.decode();start=old.index("block step(");end=old.index("block finish(",start)
 body='''block step(ts:u64,tv:u64,tn:u64)
  tfour:u64 = const() {"value":4}
  tfifteen:u64 = const() {"value":15}
  tzero:u64 = const() {"value":0}
  remaining:u64 = int.sub.wrap(tn,tfour)
  raw_nibble:u64 = int.shr.checked(tv,remaining)
  nibble:u64 = bit.and(raw_nibble,tfifteen)
  mix:u64 = bit.xor(nibble,ts)
'''
 last="tzero"
 for j in range(4):
  body+=f'  mask{j}:u64 = const() {{"value":{1<<j}}}\n  bit{j}:u64 = bit.and(mix,mask{j})\n  set{j}:bool = compare.ne(bit{j},tzero)\n  basis{j}:u64 = const() {{"value":{column(1<<j)}}}\n  col{j}:u64 = select(set{j},basis{j},tzero)\n  acc{j}:u64 = bit.xor({last},col{j})\n'
  last=f"acc{j}"
 body+='  jump loop(acc3,tv,remaining)\n'
 return (old[:start]+body+old[end:]).encode()
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--prior",type=Path,required=True);p.add_argument("--check",action="store_true");a=p.parse_args();v=author(a.prior.read_bytes())
 if a.check:assert OUT.read_bytes()==v
 else:OUT.write_bytes(v)
