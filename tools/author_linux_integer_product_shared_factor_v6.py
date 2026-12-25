#!/usr/bin/env python3
"""Anonymous scalar product: single exact duplicated u32 constant removed."""
import argparse,hashlib
from pathlib import Path
def gen(raw):
 assert hashlib.sha256(raw).hexdigest()=="68a4f401ef04114f1314d0a3894afd606619d9e7832f76a351b15c67b7d54f87"
 old=b'  last_k:u32 = const() {"value":1640531527}\n  last_product:u32 = int.mul.wrap(last_cast,last_k)'
 new=b'  last_product:u32 = int.mul.wrap(last_cast,high_k)'
 assert raw.count(old)==1 and raw.count(b'  high_k:u32 = const() {"value":1640531527}')==1
 return raw.replace(old,new)
def main():
 p=argparse.ArgumentParser();p.add_argument('--prior',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--check',action='store_true');a=p.parse_args();b=gen(a.prior.read_bytes())
 if a.check:assert b==a.output.read_bytes()
 else:a.output.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
if __name__=='__main__':main()
