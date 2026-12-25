#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import argparse,hashlib
ROOT=Path(__file__).resolve().parents[1]
def gen(old):
 assert hashlib.sha256(old).hexdigest()=="4300f0528e5adf29782f2bb79954c8599e41a66c0ec38be48a9ea9a362322c90"
 s=old.decode();needle='''  ten:u32 = const() {"value":10}
  one:u32 = const() {"value":1}
  loc:u32 = int.add.wrap(r,ten)
  minus:u32 = int.sub.wrap(loc,one)
  actual:u32 = int.sub.wrap(minus,g)
'''
 assert s.count(needle)==1
 result=s.replace(needle,'''  nine:u32 = const() {"value":9}
  minus:u32 = int.add.wrap(r,nine)
  actual:u32 = int.sub.wrap(minus,g)
''').encode()
 assert result.split(b"fn native_linux_dhry_proc4_supplied_v1(")[1]==old.split(b"fn native_linux_dhry_proc4_supplied_v1(")[1]
 return result
def main():
 p=argparse.ArgumentParser();p.add_argument("--old",type=Path,default=ROOT/"src/linux_dhry_supplied_proc245_v1.hepta");p.add_argument("--output",type=Path,default=ROOT/"src/linux_dhry_proc245_fold_v1.hepta");p.add_argument("--check",action="store_true");a=p.parse_args();b=gen(a.old.read_bytes())
 if a.check:assert b==a.output.read_bytes()
 else:a.output.write_bytes(b)
if __name__=="__main__":main()
