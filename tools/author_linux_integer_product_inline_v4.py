#!/usr/bin/env python3
"""Pure supplied integer multiplication; exact original raw expansion at three existing calls."""
import argparse,hashlib
from pathlib import Path
def gen(raw):
 assert hashlib.sha256(raw).hexdigest()=="027602a0ef13f721d3caef26659ef571142bc02a49a16703491c7c743904fd09"
 for lhs,arg,prefix in [('raw','v','slice'),('highhash','high','high'),('raw','combined','last')]:
  old=f'  {lhs}:u64 = call({arg}) {{"function":"native_linux_hash32_raw_value_v1"}}'.encode()
  new=(f'  {prefix}_cast:u32 = int.cast({arg}) {{"mode":"wrap"}}\n'
       f'  {prefix}_k:u32 = const() {{"value":1640531527}}\n'
       f'  {prefix}_product:u32 = int.mul.wrap({prefix}_cast,{prefix}_k)\n'
       f'  {lhs}:u64 = int.cast({prefix}_product) {{"mode":"wrap"}}').encode()
  assert raw.count(old)==1;raw=raw.replace(old,new)
 return raw
def main():
 p=argparse.ArgumentParser();p.add_argument('--prior',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--check',action='store_true');a=p.parse_args();b=gen(a.prior.read_bytes())
 if a.check:assert b==a.output.read_bytes()
 else:a.output.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
if __name__=='__main__':main()
