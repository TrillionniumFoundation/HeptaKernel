#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same ABI ordinary XXH32 with fixed rotate-in-round inlined."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OLD=R/'src/linux_xxh32_supplied_values_v1.hepta';OUT=R/'src/linux_xxh32_supplied_stack_alt_v1.hepta'
def generate():
 b=OLD.read_bytes();assert hashlib.sha256(b).hexdigest()=='7618e66bc2605778adfcd8c3ff19ac074b3531e466888030f0c73d0da7e7e3d9'
 x=b'  r:u32 = call(sum,thirteen) {"function":"rot32"}';y=b'  nineteen:u32 = const() {"value":19}\n  left:u32 = int.shl.checked(sum,thirteen)\n  right:u32 = int.shr.checked(sum,nineteen)\n  r:u32 = bit.or(left,right)'
 assert b.count(x)==1;return b.replace(x,y)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=generate()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
