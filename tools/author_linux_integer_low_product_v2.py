#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Equivalent low 32 bits of a fixed unsigned mathematical product."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def generate():
    s=(R/'src/linux_integer_hash_copied_values_v1.hepta').read_bytes();assert hashlib.sha256(s).hexdigest()=='f9a35564b64a1833a767f4e1d2a1ba3e90e785146b0740d59ecebad5c70647ef';before=b'''  v:u32 = int.cast(value) {"mode":"wrap"}
  k:u32 = const() {"value":1640531527}
  product:u32 = int.mul.wrap(v,k)
  result:u64 = int.cast(product) {"mode":"wrap"}
''';after=b'''  k:u64 = const() {"value":1640531527}
  product:u64 = int.mul.wrap(value,k)
  mask:u64 = const() {"value":4294967295}
  result:u64 = bit.and(product,mask)
''';assert s.count(before)==1;return s.replace(before,after).decode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_integer_low_product_v2.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(hashlib.sha256(s.encode()).hexdigest())
if __name__=='__main__':main()
