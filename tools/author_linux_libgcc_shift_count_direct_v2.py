#!/usr/bin/env python3
"""Only the prior anonymous shift-count precondition, raw unsigned test."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/"src/linux_libgcc_shift_count_direct_v2.hepta"
OLD="1c1efbb4d47c680a0e4aca952eb526b1cc48b4d4ed29498e071a9be1fa90f266"
def author(raw):
 assert hashlib.sha256(raw).hexdigest()==OLD
 q=raw.index(b"fn native_linux_libgcc_shift_count_valid_v1")
 return raw[:q]+b'''fn native_linux_libgcc_shift_count_valid_v1(count:i64) -> (bool) effects(trap) entry(start)
block start(count:i64)
  raw:u64 = int.cast(count) {"mode":"wrap"}
  max:u64 = const() {"value":63}
  ok:bool = compare.le(raw,max)
  ret(ok)
end
'''
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--prior",type=Path,required=True);p.add_argument("--check",action="store_true");a=p.parse_args();v=author(a.prior.read_bytes())
 if a.check:assert OUT.read_bytes()==v
 else:OUT.write_bytes(v)
