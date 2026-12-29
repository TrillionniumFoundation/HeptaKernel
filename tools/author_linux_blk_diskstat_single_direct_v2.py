#!/usr/bin/env python3
"""Only copied scalar ns->ms display leaf; eliminate redundant wrapper/cast."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/"src/linux_blk_diskstat_single_direct_v2.hepta"
OLD="6b4c3af134328dd2396afd7dcce3f1a81c0a4f3472b0bb217b3e940cb7b5de7a"
def author(raw):
 assert hashlib.sha256(raw).hexdigest()==OLD
 needle=b'  unit:u32 = const() {"value":1000000}\n  q:u64 = call(value,unit) {"function":"native_linux_div_u64_scalar_v1"}'
 repl=b'  unit:u64 = const() {"value":1000000}\n  q:u64 = int.div.checked(value,unit)'
 assert raw.count(needle)==1
 return raw.replace(needle,repl,1)
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--prior",type=Path,required=True);p.add_argument("--check",action="store_true");a=p.parse_args();v=author(a.prior.read_bytes())
 if a.check:assert OUT.read_bytes()==v
 else:OUT.write_bytes(v)
