#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous 32/64-bit ordinary hamming weight: sum the exact final byte counts."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def generate():
    s=(R/'src/linux_hweight_values_v1.hepta').read_text()
    assert sha(s.encode())=='90ba58f5f3db3217b3b11627905c1312b5e986cd5860d65ab1d9f42bd6942614'
    for w,m,k in [(32,0x01010101,24),(64,0x0101010101010101,56)]:
        i=s.index(f'fn native_linux_hweight{w}_value_v1(');j=s.index('  c8:u64',i);e=s.index('end\n',j)
        tail=f'''  byte_sum_factor:u64 = const() {{"value":{m}}}
  byte_shift:u64 = const() {{"value":{k}}}
  product:u64 = int.mul.wrap(counts8,byte_sum_factor)
  sum_shifted:u64 = int.shr.checked(product,byte_shift)
  lowbyte:u64 = const() {{"value":255}}
  result:u64 = bit.and(sum_shifted,lowbyte)
  ret(result)
'''
        s=s[:j]+tail+s[e:]
    return s
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_hweight_sum_product_v2.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(sha(s.encode()))
if __name__=='__main__':main()
