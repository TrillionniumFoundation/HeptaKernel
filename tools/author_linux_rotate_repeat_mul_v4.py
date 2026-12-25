#!/usr/bin/env python3
"""Anonymous supplied narrow-word rotation: non-overlapping duplicated half by multiplication."""
import argparse,hashlib,re
from pathlib import Path
def gen(raw):
 assert hashlib.sha256(raw).hexdigest()=="413546711eb04723fd64680c79b5d5477e36081fc6910eff0ef3313072094c17"
 s=raw.decode()
 for w in (8,16,32):
  for name in ('rol','ror'):
   pat=rf'^fn native_linux_{name}{w}_v1\(.*?^end\n';m=re.search(pat,s,re.M|re.S);assert m
   old='  upper:u64 = int.shl.checked(word,width)\n  duplicated:u64 = bit.or(upper,word)'
   new=f'  duplicate_factor:u64 = const() {{"value":{(1<<w)+1}}}\n  duplicated:u64 = int.mul.wrap(word,duplicate_factor)'
   n=m.group();assert n.count(old)==1;s=s[:m.start()]+n.replace(old,new)+s[m.end():]
 return s.encode()
def main():
 p=argparse.ArgumentParser();p.add_argument('--prior',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--check',action='store_true');a=p.parse_args();b=gen(a.prior.read_bytes())
 if a.check:assert b==a.output.read_bytes()
 else:a.output.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
if __name__=='__main__':main()
