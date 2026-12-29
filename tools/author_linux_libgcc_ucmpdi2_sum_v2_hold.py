#!/usr/bin/env python3
"""Unsigned ordinary comparison code 0/1/2 as sum of two Boolean indicators."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/"validation/native-linux-libgcc-ucmpdi2-sum-v2-20261224/candidate.HOLD.hepta.txt"
OLD="58a8603a57d63fea6ef64ab6b7ced275b3074a96149937762147918de7fd532b"
def author(raw):
 assert hashlib.sha256(raw).hexdigest()==OLD;head=raw[:raw.index(b"  less:bool")]
 return head+b'''  ge:bool = compare.ge(a,b)
  gt:bool = compare.gt(a,b)
  gew:u64 = int.cast(ge) {"mode":"wrap"}
  gtw:u64 = int.cast(gt) {"mode":"wrap"}
  res:u64 = int.add.wrap(gew,gtw)
  ret(res)
end
'''
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--prior",type=Path,required=True);p.add_argument("--check",action="store_true");a=p.parse_args();v=author(a.prior.read_bytes())
 if a.check:assert OUT.read_bytes()==v
 else:OUT.write_bytes(v)
