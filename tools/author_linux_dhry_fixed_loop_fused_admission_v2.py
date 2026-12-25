#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate bounded fixed-label numeric projection for first stock admission counts, not timing."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OLD=R/'src/linux_dhry_fixed_loop_fused_alt_v1.hepta';OUT=R/'src/linux_dhry_fixed_loop_fused_admission_v2.hepta'
def generate():
 b=OLD.read_bytes();assert hashlib.sha256(b).hexdigest()=='b402b92ba7ecb3b43f0447d1ff84637a2145c7668ae4fe50a0cb942514b259c2'
 needle=b'cap:u32 = const() {"value":1024}';assert b.count(needle)==1;return b.replace(needle,b'cap:u32 = const() {"value":8192}')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=generate()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
