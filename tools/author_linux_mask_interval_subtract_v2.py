#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure supplied numeric interval via difference of unsigned powers of two."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def generate():
    s=(R/'src/linux_mask_interval_values_v1.hepta').read_bytes();assert hashlib.sha256(s).hexdigest()=='cbef00de8f1c62ad463be5636c8123d34a9deaa3b35235956f55eb628a909ac5';a=s.index(b'block construct(h:u64,l:u64)\n')+len(b'block construct(h:u64,l:u64)\n');b=s.index(b'block invalid()\n',a)
    return (s[:a]+b'''  two:u64 = const() {"value":2}
  one:u64 = const() {"value":1}
  upper:u64 = int.shl.checked(two,h)
  lower:u64 = int.shl.checked(one,l)
  result:u64 = int.sub.wrap(upper,lower)
  ret(result)
'''+s[b:]).decode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_mask_interval_subtract_v2.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(hashlib.sha256(s.encode()).hexdigest())
if __name__=='__main__':main()
