#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generate threshold length selector; retain original checked write loop."""
from pathlib import Path
import argparse,hashlib
ROOT=Path(__file__).resolve().parents[1]
def gen(old):
 assert hashlib.sha256(old).hexdigest()=="bd3f5def371433abfbbb628a90dbe9d3fcdeeaba226ebec78b575abbc1f450ef"
 s=old.decode();a=s.index("  branch l_trunc count(");b=s.index("block round(",a)
 new="  branch l_trunc magnitude(l_output,l_value) check(l_output,l_value,l_full,l_full)\n"
 def node(name,threshold,lo,hi):
  return f'block {name}(o_{name}:mutbuf,v_{name}:u64)\n  t_{name}:u64 = const() {{"value":{threshold}}}\n  c_{name}:bool = compare.lt(v_{name},t_{name})\n  branch c_{name} {lo}(o_{name},v_{name}) {hi}(o_{name},v_{name})\n'
 def leaf(name,threshold,n):
  return f'block {name}(o_{name}:mutbuf,v_{name}:u64)\n  t_{name}:u64 = const() {{"value":{threshold}}}\n  a_{name}:u64 = const() {{"value":{n}}}\n  b_{name}:u64 = const() {{"value":{n+1}}}\n  c_{name}:bool = compare.lt(v_{name},t_{name})\n  n_{name}:u64 = select(c_{name},a_{name},b_{name})\n  jump round(o_{name},v_{name},n_{name})\n'
 new+=node("magnitude",10000,"low","high")+node("low",100,"small","mid")+node("high",1000000,"large","largest")
 new+=leaf("small",10,1)+leaf("mid",1000,3)+leaf("large",100000,5)+leaf("largest",10000000,7)
 result=(s[:a]+new+s[b:]).encode()
 assert result.split(b"block round(")[1]==old.split(b"block round(")[1]
 return result
def main():
 p=argparse.ArgumentParser();p.add_argument("--old",type=Path,default=ROOT/"src/linux_put_dec_reverse_values_v1.hepta");p.add_argument("--output",type=Path,default=ROOT/"src/linux_put_dec_reverse_threshold_v1.hepta");p.add_argument("--check",action="store_true");a=p.parse_args();b=gen(a.old.read_bytes())
 if a.check:assert b==a.output.read_bytes()
 else:a.output.write_bytes(b)
if __name__=="__main__":main()
