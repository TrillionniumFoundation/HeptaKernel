#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Only existing anonymous supplied-number calendar arithmetic: two fixed divisors."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def generate():
    s=(R/'src/linux_calendar_day_values_v1.hepta').read_text();assert sha(s.encode())=='e6b765b3b7965113c9294939d0c228bbaccb6d58ab99a1c882f1b3acc1a1bc2e'
    pairs=[('  q:u64 = call(low,k) {"function":"native_linux_div64_u64_scalar_v1"}\n','''  q_magic:u64 = const() {"value":1531969483}
  q_shift:u64 = const() {"value":52}
  q_product:u64 = int.mul.wrap(low,q_magic)
  q:u64 = int.shr.checked(q_product,q_shift)
'''),('  md1:u64 = call(md0,aa) {"function":"native_linux_div64_u64_scalar_v1"}\n','''  md_magic:u64 = const() {"value":31345}
  md_shift:u64 = const() {"value":26}
  md_product:u64 = int.mul.wrap(md0,md_magic)
  md1:u64 = int.shr.checked(md_product,md_shift)
''')]
    for old,new in pairs:assert s.count(old)==1;s=s.replace(old,new)
    return s
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_calendar_day_low_div_magic_v2.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(sha(s.encode()))
if __name__=='__main__':main()
