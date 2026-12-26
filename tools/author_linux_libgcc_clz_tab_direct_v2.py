#!/usr/bin/env python3
"""Only the old 0..255 callable value leaf specializes its bit-width calculation."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
OUT=R/"src/linux_libgcc_clz_tab_direct_v2.hepta"
OLD="2d1f10b3d970d2a0e01268f461b1ca8eca41dda14bceed37066c26b21cb336b7"
def author(raw):
 assert hashlib.sha256(raw).hexdigest()==OLD
 p=raw.index(b'fn native_linux_libgcc_clz_tab_byte_value_v1')
 return raw[:p]+b'''fn native_linux_libgcc_clz_tab_byte_value_v1(val:u64) -> (u64) effects(trap) entry(start)
block start(val:u64)
  max:u64 = const() {"value":255}
  bounded:bool = compare.le(val,max)
  branch bounded valid(val) invalid()
block valid(v_val:u64)
  vz:u64 = const() {"value":0}
  nz:bool = compare.ne(v_val,vz)
  branch nz count(v_val) absent()
block absent()
  az:u64 = const() {"value":0}
  ret(az)
block count(cv:u64)
  z:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  four:u64 = const() {"value":4}
  h4:u64 = int.shr.checked(cv,four)
  b4:bool = compare.ne(h4,z)
  w4:u64 = select(b4,h4,cv)
  i4:u64 = select(b4,four,z)
  h2:u64 = int.shr.checked(w4,two)
  b2:bool = compare.ne(h2,z)
  w2:u64 = select(b2,h2,w4)
  i2:u64 = select(b2,two,z)
  h1:u64 = int.shr.checked(w2,one)
  b1:bool = compare.ne(h1,z)
  i1:u64 = select(b1,one,z)
  t:u64 = int.add.wrap(i4,i2)
  tt:u64 = int.add.wrap(t,i1)
  result:u64 = int.add.wrap(tt,one)
  ret(result)
block invalid()
  bad:u64 = const() {"value":18446744073709551594}
  ret(bad)
end
'''
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--prior",type=Path,required=True);p.add_argument("--check",action="store_true");a=p.parse_args();v=author(a.prior.read_bytes())
 if a.check:assert OUT.read_bytes()==v
 else:OUT.write_bytes(v)
