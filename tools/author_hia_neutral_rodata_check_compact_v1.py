#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import argparse,hashlib,re
from pathlib import Path
from author_hia_neutral_rodata_check_v1 import author as original
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_rodata_check_compact_v1.hepta'
def author():
 s=original().decode().replace('native_hia_neutral_rodata_check_v1','native_hia_neutral_rodata_check_compact_v1')
 count=len(re.findall(r'^block check[0-9]+\(',s,re.M))
 start=s.index('block check0(');end=s.index('block tail(',start)
 body='block check0(go:readbuf,gn:u64)\n'
 for i in range(count):
  body+=f'  result{i}:u64 = call(go) {{"function":"group{i}"}}\n'
  if i:body+=f'  join{i}:u64 = bit.or(result{i},'+('result0' if i==1 else f'join{i-1}')+')\n'
 body+=f'  zero:u64 = const() {{"value":0}}\n  okay:bool = compare.eq(join{count-1},zero)\n  branch okay tail(go,gn) metadata_bad()\n'
 return (s[:start]+body+s[end:]).encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
