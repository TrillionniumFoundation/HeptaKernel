#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import argparse,hashlib
ROOT=Path(__file__).resolve().parents[1]
def gen(old):
 assert hashlib.sha256(old).hexdigest()=="c07059076da196c9371c8406ee11d22291ab19ff59d0dc7f2ad3808267e383b4"
 s=old.decode();a=s.index("  eq0:bool =");b=s.index("  out:u64 = select(valid,c,bad)",a)
 result=s[:a]+'''  seven:u64 = const() {"value":7}
  table:u64 = const() {"value":732}
  safe_index:u64 = bit.and(e,seven)
  shift:u64 = int.mul.wrap(safe_index,two)
  lane:u64 = int.shr.checked(table,shift)
  base:u64 = bit.and(lane,three)
  eq1:bool = compare.eq(e,one)
  above:bool = compare.gt(glob,hundred)
  override:bool = bool.and(eq1,above)
  c:u64 = select(override,zero,base)
'''+s[b:]
 b=result.encode();assert b.split(b"  seven:u64 =")[0]==old.split(b"  eq0:bool =")[0] and b.split(b"  out:u64 = select(valid,c,bad)")[1]==old.split(b"  out:u64 = select(valid,c,bad)")[1]
 return b
def main():
 p=argparse.ArgumentParser();p.add_argument("--old",type=Path,default=ROOT/"src/linux_dhry_supplied_scalar_v1.hepta");p.add_argument("--output",type=Path,default=ROOT/"src/linux_dhry_proc6_table_v1.hepta");p.add_argument("--check",action="store_true");a=p.parse_args();b=gen(a.old.read_bytes())
 if a.check:assert b==a.output.read_bytes()
 else:a.output.write_bytes(b)
if __name__=="__main__":main()
