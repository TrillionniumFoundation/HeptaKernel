#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One read borrow for all four anonymous bytes and exact four-byte exchange."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def build(prior):
 s=(prior/'src/linux_sort_s32_stack_alt_v1.hepta').read_text();assert sha(s.encode())=='5d00c70c51b77cde2f99f2055e2af0eb161969f114e3c1005ef544cfc9a6ac09';start=s.index('fn swap(');end=s.index('\nend\n',start)+5
 lines=['fn swap(input:mutbuf,a:u64,b:u64) -> (u64) effects(read,write,trap) entry(start)','block start(input:mutbuf,a:u64,b:u64)','  four:u64 = const() {"value":4}','  aa:u64 = int.mul.wrap(a,four)','  bb:u64 = int.mul.wrap(b,four)']
 for i in range(4):
  if i:
   lines+=['  k%d:u64 = const() {"value":%d}'%(i,i),f'  ai{i}:u64 = int.add.wrap(aa,k{i})',f'  bi{i}:u64 = int.add.wrap(bb,k{i})']
  lines += [f'  ap{i}:usize = int.cast('+ (f'ai{i}' if i else 'aa')+') {"mode":"wrap"}',f'  bp{i}:usize = int.cast('+ (f'bi{i}' if i else 'bb')+') {"mode":"wrap"}']
 lines+=['  view:readbuf = borrow.read(input)']
 for i in range(4):lines += [f'  x{i}:u8 = buffer.load(view,ap{i})',f'  y{i}:u8 = buffer.load(view,bp{i})']
 lines+=['  _ = loan.end(view)']
 for i in range(4):lines += [f'  _ = buffer.store(input,ap{i},y{i})',f'  _ = buffer.store(input,bp{i},x{i})']
 lines+=['  zero:u64 = const() {"value":0}','  ret(zero)','end',''];return (s[:start]+'\n'.join(lines)+s[end:]).encode()
def main():
 p=argparse.ArgumentParser();p.add_argument('--prior-root',required=True,type=Path);p.add_argument('--check',action='store_true');a=p.parse_args();out=build(a.prior_root);path=R/'src/linux_sort_s32_swap4_alt_v1.hepta'
 if a.check:assert path.read_bytes()==out
 else:path.write_bytes(out)
 print(sha(out))
if __name__=='__main__':main()
