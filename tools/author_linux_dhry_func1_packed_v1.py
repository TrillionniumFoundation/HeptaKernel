#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import argparse,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OLD_SHA="c07059076da196c9371c8406ee11d22291ab19ff59d0dc7f2ad3808267e383b4"
def gen(b):
 assert hashlib.sha256(b).hexdigest()==OLD_SHA
 a=b.index(b'  e:u64 = select(same,one,zero)')
 e=b.index(b'  bad:u64 = const()',a)
 new=b'''  ahi:u64 = int.shl.checked(a,shift)
  equal_packed:u64 = bit.or(ahi,one)
  phi:u64 = int.shl.checked(prior,shift)
  packed:u64 = select(same,equal_packed,phi)
'''
 return b[:a]+new+b[e:]
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
 b=gen((ROOT/'src/linux_dhry_supplied_scalar_v1.hepta').read_bytes());out=ROOT/'src/linux_dhry_func1_packed_v1.hepta'
 if a.check:assert b==out.read_bytes()
 else:out.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
if __name__=="__main__":main()
