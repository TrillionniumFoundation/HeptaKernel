#!/usr/bin/env python3
"""Pure supplied-integer product projection: existing valid outer range avoids redundant inner check."""
import argparse,hashlib
from pathlib import Path
def gen(raw):
 assert hashlib.sha256(raw).hexdigest()=="f9a35564b64a1833a767f4e1d2a1ba3e90e785146b0740d59ecebad5c70647ef"
 old=b'  result:u64 = call(combined,b) {"function":"native_linux_hash32_slice_value_v1"}'
 new=b'''  raw:u64 = call(combined) {"function":"native_linux_hash32_raw_value_v1"}
  shift:u64 = int.sub.wrap(c32,b)
  result:u64 = int.shr.checked(raw,shift)'''
 assert raw.count(old)==1
 return raw.replace(old,new)
def main():
 p=argparse.ArgumentParser();p.add_argument('--prior',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--check',action='store_true');a=p.parse_args();b=gen(a.prior.read_bytes())
 if a.check:assert b==a.output.read_bytes()
 else:a.output.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
if __name__=='__main__':main()
