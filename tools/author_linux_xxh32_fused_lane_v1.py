#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-level anonymous four-byte numerical lane round, exact old scalar math."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def fn(s,name):
 a=s.index('fn '+name+'(');b=s.index('\nend\n',a)+5;return s[a:b]
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_xxh32_supplied_stack_alt_v1.hepta').read_text();assert sha(s.encode())=='fabc29b5340a1e97ae9a591dd9d29783fc2e0ef8e126be706756f2a3841cd768'
 load=fn(s,'load_le32');rnd=fn(s,'round32');l=load[load.index('  i0:u64'):load.index('  ret(res)')];old='''  i0:u64 = const() {"value":0}
  s0:u32 = const() {"value":0}
  at0:u64 = int.add.wrap(base,i0)
  idx0:usize = int.cast(at0) {"mode":"wrap"}
  b0:u8 = buffer.load(input,idx0)
  u0:u32 = int.cast(b0) {"mode":"wrap"}
  word0:u32 = int.shl.checked(u0,s0)
''';new='''  idx0:usize = int.cast(base) {"mode":"wrap"}
  b0:u8 = buffer.load(input,idx0)
  word0:u32 = int.cast(b0) {"mode":"wrap"}
''';assert l.count(old)==1;l=l.replace(old,new);r=rnd[rnd.index('  p1:u32'):].replace('int.mul.wrap(val,p2)','int.mul.wrap(res,p2)');assert r!=rnd[rnd.index('  p1:u32'):];fused='fn lane_round(input:readbuf,base:u64,seed:u32) -> (u32) effects(read,trap) entry(start)\nblock start(input:readbuf,base:u64,seed:u32)\n'+l+r
 start=s.index('  w0:u32 = call(q_input,q_i)');end=s.index('  next:u64 =',start);s=s[:start]+'''  r0:u32 = call(q_input,q_i,q_v1) {"function":"lane_round"}
  r1:u32 = call(q_input,i1,q_v2) {"function":"lane_round"}
  r2:u32 = call(q_input,i2,q_v3) {"function":"lane_round"}
  r3:u32 = call(q_input,i3,q_v4) {"function":"lane_round"}
'''+s[end:];assert '"function":"round32"' not in s;s=s.replace(rnd,fused);assert fn(s,'load_le32')==load;path=R/'src/linux_xxh32_fused_lane_v1.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
