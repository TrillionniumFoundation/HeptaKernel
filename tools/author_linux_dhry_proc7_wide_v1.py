#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import argparse,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OLD_SHA="c07059076da196c9371c8406ee11d22291ab19ff59d0dc7f2ad3808267e383b4"
def gen(b):
 assert hashlib.sha256(b).hexdigest()==OLD_SHA
 a=b.index(b'  x:u32 = int.cast(a)')
 e=b.index(b'  bad:u64 = const()',a)
 new=b'''  two:i64 = const() {"value":2}
  z:i64 = int.add.wrap(a,two)
  res:i64 = int.add.wrap(b,z)
  wide:u64 = int.cast(res) {"mode":"wrap"}
  mask:u64 = const() {"value":4294967295}
  u:u64 = bit.and(wide,mask)
'''
 return b[:a]+new+b[e:]
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
 b=gen((ROOT/'src/linux_dhry_supplied_scalar_v1.hepta').read_bytes());out=ROOT/'src/linux_dhry_proc7_wide_v1.hepta'
 if a.check:assert b==out.read_bytes()
 else:out.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
if __name__=='__main__':main()
