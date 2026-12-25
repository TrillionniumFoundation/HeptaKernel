#!/usr/bin/env python3
"""Anonymous scalar prepare-only two's-complement low-bit multiplication."""
import argparse,hashlib
from pathlib import Path
OLD='72f9449d8cc76f833da3ef96f592fe7e5ed32912e7ba4ffc9a712b294f4f50c6'
def author(raw):
 assert hashlib.sha256(raw).hexdigest()==OLD
 a=raw.index(b'fn native_linux_dynamic_field_get_value_v1(')
 old=b'  shift:u64 = call(m) {"function":"native_linux_ffs64_nonzero_v1"}\n  placed:u64 = int.shl.checked(w,shift)\n'
 new=b'  zero:u64 = const() {"value":0}\n  negative:u64 = int.sub.wrap(zero,m)\n  low:u64 = bit.and(m,negative)\n  placed:u64 = int.mul.wrap(w,low)\n'
 assert raw[:a].count(old)==1
 return raw[:a].replace(old,new,1)+raw[a:]
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--prior',required=True,type=Path);p.add_argument('--output',required=True,type=Path);p.add_argument('--check',action='store_true');a=p.parse_args();b=author(a.prior.read_bytes())
 if a.check:assert a.output.read_bytes()==b
 else:a.output.write_bytes(b)
