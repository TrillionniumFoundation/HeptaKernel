#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import argparse,hashlib
ROOT=Path(__file__).resolve().parents[1]
def gen(old):
 assert hashlib.sha256(old).hexdigest()=="fe63baaab7aecceb979984a5dd7cff24557137d906217cfcf3b1b8de2b55f3b1"
 s=old.decode();a=s.index("  idx1:usize =");b=s.index("  read:readbuf =",a)
 body='''  idx1:usize = int.mul.wrap(loc,four)
  idx2:usize = int.add.wrap(idx1,four)
  one_twenty:usize = const() {"value":120}
  idx3:usize = int.add.wrap(idx1,one_twenty)
  coeff:usize = const() {"value":204}
  d0byte0:usize = int.mul.wrap(loc,coeff)
  d0byte:usize = int.add.wrap(d0byte0,twohundred)
  d1byte:usize = int.add.wrap(d0byte,four)
  dmbyte:usize = int.sub.wrap(d0byte,four)
  four_thousand:usize = const() {"value":4000}
  obyte:usize = int.add.wrap(d0byte,four_thousand)
'''
 result=s[:a]+body+s[b:]
 for line in ('  one:usize = const() {"value":1}\n','  twenty:usize = const() {"value":20}\n','  thirty:usize = const() {"value":30}\n','  fifty:usize = const() {"value":50}\n'):
  assert result.count(line)==1;result=result.replace(line,'')
 b=result.encode();assert b.split(b"  read:readbuf =")[1]==old.split(b"  read:readbuf =")[1]
 assert b.split(b"block project(")[0]==old.split(b"block project(")[0]
 return b
def main():
 p=argparse.ArgumentParser();p.add_argument("--old",type=Path,default=ROOT/"src/linux_dhry_supplied_proc8_v1.hepta");p.add_argument("--output",type=Path,default=ROOT/"src/linux_dhry_proc8_affine_v1.hepta");p.add_argument("--check",action="store_true");a=p.parse_args();b=gen(a.old.read_bytes())
 if a.check:assert b==a.output.read_bytes()
 else:a.output.write_bytes(b)
if __name__=="__main__":main()
