#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same ABI fixed-label final-state projection, no benchmark instruction-timing claim."""
import argparse,hashlib,re
from pathlib import Path
R=Path(__file__).resolve().parents[1];OLD=R/'src/linux_dhry_fixed_loop_control_v1.hepta';OUT=R/'src/linux_dhry_fixed_loop_fused_alt_v1.hepta'
def generate():
 raw=OLD.read_bytes();assert hashlib.sha256(raw).hexdigest()=='fa4d2bf04f652bdf01a58400455964e13ae87988caca7bca0f07daefb612a2fc';s=raw.decode()
 pre=s[s.index('block start('):s.index('block loop(')]
 pre=pre.replace('  initial:u64 = const() {"value":0}\n  branch ok loop(v_arrays,v_records,v_meta,v_n,initial) invalid()','  branch ok apply(v_arrays,v_records,v_meta,v_n) invalid()\n')
 assert 'branch ok apply' in pre
 helper=s[s.index('fn read32('):]
 meta=s[s.index('block done('):s.index('block invalid()\n  fail')]
 meta=meta.replace('block done(d_meta:mutbuf)','fn write_meta(d_meta:mutbuf) -> () effects(write,trap) entry(start)\nblock start(d_meta:mutbuf)').replace('  success:u64 = const() {"value":0}\n  ret(success)','  ret()\nend')
 head='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_dhry_fixed_loop_control_v1)
fn native_linux_dhry_fixed_loop_control_v1(arrays:mutbuf,records:mutbuf,meta:mutbuf) -> (u64) effects(read,write,trap) entry(start)
'''
 apply='''block apply(a:mutbuf,r0:mutbuf,m:mutbuf,nv:u64)
  _ = call(a,nv) {"function":"write_arrays"}
  _ = call(r0) {"function":"write_records"}
  _ = call(m) {"function":"write_meta"}
  success:u64 = const() {"value":0}
  ret(success)
block invalid()
  error:u64 = const() {"value":9223372036854775808}
  ret(error)
end
'''
 arrays='''fn write_arrays(a:mutbuf,n:u64) -> () effects(read,write,trap) entry(start)
block start(a:mutbuf,n:u64)
  off:usize = const() {"value":1828}
  v:readbuf = borrow.read(a)
  old:u32 = call(v,off) {"function":"read32"}
  _ = loan.end(v)
  count:u32 = int.cast(n) {"mode":"wrap"}
  value:u32 = int.add.wrap(old,count)
  _ = call(a,off,value) {"function":"store32"}
  seven:u32 = const() {"value":7}
  eight:u32 = const() {"value":8}
  o32:usize = const() {"value":32}
  o36:usize = const() {"value":36}
  o152:usize = const() {"value":152}
  o1832:usize = const() {"value":1832}
  o1836:usize = const() {"value":1836}
  o5832:usize = const() {"value":5832}
  _ = call(a,o32,seven) {"function":"store32"}
  _ = call(a,o36,seven) {"function":"store32"}
  _ = call(a,o152,eight) {"function":"store32"}
  _ = call(a,o1832,eight) {"function":"store32"}
  _ = call(a,o1836,eight) {"function":"store32"}
  _ = call(a,o5832,seven) {"function":"store32"}
  ret()
end
'''
 records='''fn write_records(r:mutbuf) -> () effects(read,write,trap) entry(start)
block start(r:mutbuf)
  seventeen:u32 = const() {"value":17}
  eighteen:u32 = const() {"value":18}
  one:u32 = const() {"value":1}
  zero:u32 = const() {"value":0}
  a12:usize = const() {"value":12}
  b0:usize = const() {"value":47}
  b4:usize = const() {"value":51}
  b8:usize = const() {"value":55}
  b12:usize = const() {"value":59}
  i0:usize = const() {"value":0}
  _ = call(r,a12,seventeen) {"function":"store32"}
  _ = call(r,b0,one) {"function":"store32"}
  _ = call(r,b4,zero) {"function":"store32"}
  _ = call(r,b8,one) {"function":"store32"}
  _ = call(r,b12,eighteen) {"function":"store32"}
  jump copy(r,i0)
block copy(cp:mutbuf,i:usize)
  cap:usize = const() {"value":31}
  more:bool = compare.lt(i,cap)
  branch more copybyte(cp,i) done()
block copybyte(c:mutbuf,ci:usize)
  left:usize = const() {"value":16}
  right:usize = const() {"value":63}
  stride:usize = const() {"value":1}
  a:usize = int.add.wrap(left,ci)
  b:usize = int.add.wrap(right,ci)
  v:readbuf = borrow.read(c)
  ch:u8 = buffer.load(v,a)
  _ = loan.end(v)
  _ = buffer.store(c,b,ch)
  next:usize = int.add.wrap(ci,stride)
  jump copy(c,next)
block done()
  ret()
end
'''
 return ('\n'.join(line for line in (head+pre+apply+arrays+records+meta+helper).splitlines() if line)+'\n').encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();b=generate()
 if a.check:assert OUT.read_bytes()==b
 else:OUT.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
