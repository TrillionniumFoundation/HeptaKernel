#!/usr/bin/env python3
"""Pure anonymous nibble popcount table; 3-bit slots exactly fit values0..4."""
import argparse,hashlib
from pathlib import Path
PIN='7a6768d67512a4faf3abe91bfe4bf16f7b83bace34e62defc420688fa553e4a6'
TABLE=sum(n.bit_count()<<(3*n) for n in range(16))
def derive(s):
 assert hashlib.sha256(s).hexdigest()==PIN
 i=s.index(b'fn native_linux_hweight8_value_v1(');j=s.index(b'\nend\n',i)+5;b=s[i:j]
 for n in range(16):assert 0<=n.bit_count()<=4 and 0<=3*n<=45 and ((TABLE>>(3*n))&7)==n.bit_count()
 old=b'  table:u64 = const() {"value":4841987667533046032}'
 assert b.count(old)==1 and b.count(b'  two:u64 = const() {"value":2}')==1
 b=b.replace(old,f'  table:u64 = const() {{"value":{TABLE}}}'.encode()).replace(b'  two:u64 = const() {"value":2}',b'  three:u64 = const() {"value":3}')
 for n in (0,1):
  old=f'int.shl.checked(n{n},two)'.encode();assert b.count(old)==1;b=b.replace(old,f'int.mul.wrap(n{n},three)'.encode())
 return s[:i]+b+s[j:]
def main():
 p=argparse.ArgumentParser();p.add_argument('--prior',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--check',action='store_true');a=p.parse_args();out=derive(a.prior.read_bytes())
 if a.check:assert a.output.read_bytes()==out
 else:a.output.write_bytes(out)
 print(TABLE)
if __name__=='__main__':main()
