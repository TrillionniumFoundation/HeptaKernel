#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One fixed copied-numeric read/write structural alternative, same arithmetic."""
from pathlib import Path
HELPERS='''fn read_word(input:readbuf,index:u64,wb:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,index:u64,wb:u64)
  off:u64 = int.mul.wrap(index,wb)
  zero:u64 = const() {"value":0}
  jump read_loop(input,off,wb,zero,zero)
block read_loop(li:readbuf,lo:u64,lw:u64,lj:u64,la:u64)
  more:bool = compare.lt(lj,lw)
  branch more read_byte(li,lo,lw,lj,la) read_done(la)
block read_byte(bi:readbuf,bo:u64,bw:u64,bj:u64,ba:u64)
  p:u64 = int.add.wrap(bo,bj)
  pos:usize = int.cast(p) {"mode":"wrap"}
  raw:u8 = buffer.load(bi,pos)
  v:u64 = int.cast(raw) {"mode":"wrap"}
  eight_read:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bj,eight_read)
  part:u64 = int.shl.checked(v,shift)
  acc:u64 = bit.or(ba,part)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(bj,one)
  jump read_loop(bi,bo,bw,next,acc)
block read_done(a:u64)
  ret(a)
end
fn write_word(output:mutbuf,index:u64,wb:u64,value:u64) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,index:u64,wb:u64,value:u64)
  off:u64 = int.mul.wrap(index,wb)
  zero:u64 = const() {"value":0}
  jump write_loop(output,off,wb,value,zero)
block write_loop(lo:mutbuf,lb:u64,lw:u64,lv:u64,lj:u64)
  more:bool = compare.lt(lj,lw)
  branch more write_byte(lo,lb,lw,lv,lj) write_done()
block write_byte(bo:mutbuf,bb:u64,bw:u64,bv:u64,bj:u64)
  p:u64 = int.add.wrap(bb,bj)
  pos:usize = int.cast(p) {"mode":"wrap"}
  eight_write:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bj,eight_write)
  raw:u64 = int.shr.checked(bv,shift)
  byte:u8 = int.cast(raw) {"mode":"wrap"}
  _ = buffer.store(bo,pos,byte)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(bj,one)
  jump write_loop(bo,bb,bw,bv,next)
block write_done()
  status:u64 = const() {"value":0}
  ret(status)
end
'''
def generate(source):
    s=source.decode();assert s.count('fn read_word(')==1
    p=s.index('fn read_word(');core=s[:p];lines=core.splitlines(keepends=True);imports=[l for l in lines if l.startswith('import ')]
    assert len(imports)==4 and all('unaligned_le' in l for l in imports)
    return (''.join(l for l in lines if l not in imports)+HELPERS).encode()
if __name__=='__main__':
    root=Path(__file__).resolve().parents[1]/'src';n='linux_sched_supplied_word_vector_shift';(root/(n+'_stack_alt_v1.hepta')).write_bytes(generate((root/(n+'_v1.hepta')).read_bytes()))
