#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One fixed scratch read structural alternative for anonymous value chain."""
from pathlib import Path
IMPORT='import native_linux_get_unaligned_le64_v1(readbuf,u64) -> (u64) effects(read,trap)\n'
OLD1='''  vw:readbuf = borrow.read_range(ms,off,eight_m)
  raw:u64 = call(vw,zero_m) {"function":"native_linux_get_unaligned_le64_v1"}
  _ = loan.end(vw)
'''
OLD2='''  v:readbuf = borrow.read_range(ts,offset,size_t)
  arg:u64 = call(v,zero_t) {"function":"native_linux_get_unaligned_le64_v1"}
  _ = loan.end(v)
'''
NEW1='''  raw:u64 = call(ms,off) {"function":"read_fixed_scratch_le64"}
'''
NEW2='''  arg:u64 = call(ts,offset) {"function":"read_fixed_scratch_le64"}
'''
HELPER='''fn read_fixed_scratch_le64(view:mutbuf,base:usize) -> (u64) effects(read,trap) entry(start)
block start(view:mutbuf,base:usize)
  zi:usize = const() {"value":0}
  zv:u64 = const() {"value":0}
  jump read_loop(view,base,zi,zv)
block read_loop(lv:mutbuf,lb:usize,li:usize,la:u64)
  eight:usize = const() {"value":8}
  more:bool = compare.lt(li,eight)
  branch more read_byte(lv,lb,li,la) read_done(la)
block read_byte(bv:mutbuf,bb:usize,bi:usize,ba:u64)
  pos:usize = int.add.wrap(bb,bi)
  byte:u8 = buffer.load(bv,pos)
  v:u64 = int.cast(byte) {"mode":"wrap"}
  idx:u64 = int.cast(bi) {"mode":"wrap"}
  eight_b:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(idx,eight_b)
  part:u64 = int.shl.checked(v,shift)
  acc:u64 = bit.or(ba,part)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(bi,one)
  jump read_loop(bv,bb,next,acc)
block read_done(result:u64)
  ret(result)
end
'''
def generate(source):
    s=source.decode()
    for x in (IMPORT,OLD1,OLD2):assert s.count(x)==1
    return (s.replace(IMPORT,'').replace(OLD1,NEW1).replace(OLD2,NEW2)+HELPER).encode()
if __name__=='__main__':
    r=Path(__file__).resolve().parents[1]/'src';s=r/'linux_sched_supplied_word_mask_chain_v1.hepta';(r/'linux_sched_supplied_word_mask_chain_stack_alt_v1.hepta').write_bytes(generate(s.read_bytes()))
