#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One structural decomposition of the original bounded ordinary i386 chain writer."""
import argparse,hashlib
from pathlib import Path
from author_hia_neutral_i386_chain_object_v1 import author as original
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_chain_object_compact_v1.hepta'
def author():
 s=original().decode().replace('native_hia_neutral_i386_chain_object_v1','native_hia_neutral_i386_chain_object_compact_v1')
 s=s.replace('branch abc verify_start(count,records,out,bytes) bad()','branch abc verify_start(records,out,bytes) bad()')
 a=s.index('block verify_start(');b=s.index('block clear(',a)
 s=s[:a]+'''block verify_start(vr:readbuf,vo:mutbuf,vn:u64)
  vz:u64 = const() {"value":0}
  check:u64 = call(vr,vn) {"function":"verify_records"}
  valid:bool = compare.eq(check,vz)
  branch valid clear(vr,vo,vn,vz) bad()
'''+s[b:]
 a=s.index('fn opcode(')
 s=s[:a]+'''fn verify_records(records:readbuf,len:u64) -> (u64) effects(read,trap) entry(start)
block start(records:readbuf,len:u64)
  z:u64 = const() {"value":0}
  empty:bool = compare.eq(len,z)
  branch empty good() loop(records,len,z)
block loop(li:readbuf,ln:u64,lj:u64)
  pos:usize = int.cast(lj) {"mode":"wrap"}
  tag:u8 = buffer.load(li,pos)
  five:u8 = const() {"value":5}
  ok:bool = compare.lt(tag,five)
  branch ok advance(li,ln,lj) bad()
block advance(ai:readbuf,an:u64,aj:u64)
  a5:u64 = const() {"value":5}
  next:u64 = int.add.wrap(aj,a5)
  more:bool = compare.lt(next,an)
  branch more loop(ai,an,next) good()
block good()
  zero:u64 = const() {"value":0}
  ret(zero)
block bad()
  error:u64 = const() {"value":1}
  ret(error)
end
'''+s[a:]
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
