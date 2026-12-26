#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One fixed numerical word serialization alternative, same projection ABI."""
from pathlib import Path
def get_helper(w):
    return f'''fn read{w}_value(input:readbuf,offset:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,offset:u64)
  zero:u64 = const() {{"value":0}}
  jump loop(input,offset,zero,zero)
block loop(li:readbuf,lo:u64,lj:u64,la:u64)
  limit:u64 = const() {{"value":{w//8}}}
  more:bool = compare.lt(lj,limit)
  branch more byte(li,lo,lj,la) done(la)
block byte(bi:readbuf,bo:u64,bj:u64,ba:u64)
  p:u64 = int.add.wrap(bo,bj)
  pos:usize = int.cast(p) {{"mode":"wrap"}}
  raw:u8 = buffer.load(bi,pos)
  v:u64 = int.cast(raw) {{"mode":"wrap"}}
  eight_read:u64 = const() {{"value":8}}
  shift:u64 = int.mul.wrap(bj,eight_read)
  part:u64 = int.shl.checked(v,shift)
  acc:u64 = bit.or(ba,part)
  one:u64 = const() {{"value":1}}
  next:u64 = int.add.wrap(bj,one)
  jump loop(bi,bo,next,acc)
block done(a:u64)
  ret(a)
end
'''
def put_helper(w):
    return f'''fn write{w}_value(output:mutbuf,offset:u64,value:u64) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,offset:u64,value:u64)
  zero:u64 = const() {{"value":0}}
  jump loop(output,offset,value,zero)
block loop(lo:mutbuf,lb:u64,lv:u64,lj:u64)
  limit:u64 = const() {{"value":{w//8}}}
  more:bool = compare.lt(lj,limit)
  branch more byte(lo,lb,lv,lj) done()
block byte(bo:mutbuf,bb:u64,bv:u64,bj:u64)
  p:u64 = int.add.wrap(bb,bj)
  pos:usize = int.cast(p) {{"mode":"wrap"}}
  eight_write:u64 = const() {{"value":8}}
  shift:u64 = int.mul.wrap(bj,eight_write)
  raw:u64 = int.shr.checked(bv,shift)
  byte:u8 = int.cast(raw) {{"mode":"wrap"}}
  _ = buffer.store(bo,pos,byte)
  one:u64 = const() {{"value":1}}
  next:u64 = int.add.wrap(bj,one)
  jump loop(bo,bb,bv,next)
block done()
  status:u64 = const() {{"value":0}}
  ret(status)
end
'''
def generate(source):
    s=source.decode();lines=s.splitlines(keepends=True);imports=[l for l in lines if l.startswith('import ')]
    assert len(imports)==4 and all('unaligned_le' in l for l in imports)
    out=''.join(l for l in lines if l not in imports)
    for w in (32,64):
        out=out.replace('native_linux_get_unaligned_le%d_v1'%w,'read%d_value'%w).replace('native_linux_put_unaligned_le%d_v1'%w,'write%d_value'%w)
        out+=get_helper(w)+put_helper(w)
    return out.encode()
if __name__=='__main__':
    r=Path(__file__).resolve().parents[1]/'src';n='linux_sched_supplied_word_width_projection';(r/(n+'_stack_alt_v1.hepta')).write_bytes(generate((r/(n+'_v1.hepta')).read_bytes()))
