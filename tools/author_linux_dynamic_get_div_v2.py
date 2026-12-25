#!/usr/bin/env python3
"""Anonymous copied numeric GET only, preserving qualified PREP product."""
import argparse,hashlib
from pathlib import Path
OLD='c4c6882503a72ee7c98ff8abbdfd4a1fc4adc35c8c677a9d378c2bb541c331f1'
def author(raw):
 assert hashlib.sha256(raw).hexdigest()==OLD
 a=raw.index(b'fn native_linux_dynamic_field_get_value_v1(')
 old=b'  shift:u64 = call(m) {"function":"native_linux_ffs64_nonzero_v1"}\n  masked:u64 = bit.and(w,m)\n  result:u64 = int.shr.checked(masked,shift)\n'
 new=b'  zero:u64 = const() {"value":0}\n  negative:u64 = int.sub.wrap(zero,m)\n  low:u64 = bit.and(m,negative)\n  masked:u64 = bit.and(w,m)\n  result:u64 = int.div.checked(masked,low)\n'
 imp=b'import native_linux_ffs64_nonzero_v1(u64) -> (u64) effects(trap)\n'
 assert raw[a:].count(old)==1 and raw[:a].count(imp)==1
 return raw[:a].replace(imp,b'',1)+raw[a:].replace(old,new,1)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--prior',required=True,type=Path);p.add_argument('--output',required=True,type=Path);p.add_argument('--check',action='store_true');a=p.parse_args();b=author(a.prior.read_bytes())
 if a.check:assert a.output.read_bytes()==b
 else:a.output.write_bytes(b)
