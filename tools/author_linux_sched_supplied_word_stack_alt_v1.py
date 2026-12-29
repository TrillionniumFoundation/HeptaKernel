#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One fixed ordinary output-only structural alternative, same math ABI."""
from pathlib import Path
import re
IMPORT='import native_linux_put_unaligned_le64_v1(mutbuf,u64,u64) -> (u64) effects(write,trap)\n'
GEN='''block finish(fo:mutbuf,fr:u64,fd:u64,fp:u64,fc:u64,fi:u64)
  zero_f:usize = const() {"value":0}
  jump emit(fo,fr,fd,fp,fc,fi,zero_f)
block emit(eo:mutbuf,er:u64,ed:u64,ep:u64,ec:u64,ef:u64,ei:usize)
  size_e:usize = const() {"value":40}
  more:bool = compare.lt(ei,size_e)
  branch more emit_byte(eo,er,ed,ep,ec,ef,ei) done()
block emit_byte(bo:mutbuf,br:u64,bd:u64,bp:u64,bc:u64,bf:u64,bi:usize)
  idx:u64 = int.cast(bi) {"mode":"wrap"}
  three:u64 = const() {"value":3}
  field:u64 = int.shr.checked(idx,three)
  zero_b:u64 = const() {"value":0}
  one_b:u64 = const() {"value":1}
  two_b:u64 = const() {"value":2}
  israw:bool = compare.eq(field,zero_b)
  isdata:bool = compare.eq(field,one_b)
  isprep:bool = compare.eq(field,two_b)
  iscreated:bool = compare.eq(field,three)
  v0:u64 = select(iscreated,bc,bf)
  v1:u64 = select(isprep,bp,v0)
  v2:u64 = select(isdata,bd,v1)
  v:u64 = select(israw,br,v2)
  seven:u64 = const() {"value":7}
  eight_b:u64 = const() {"value":8}
  low:u64 = bit.and(idx,seven)
  shift:u64 = int.mul.wrap(low,eight_b)
  raw:u64 = int.shr.checked(v,shift)
  byte:u8 = int.cast(raw) {"mode":"wrap"}
  _ = buffer.store(bo,bi,byte)
  one_i:usize = const() {"value":1}
  next:usize = int.add.wrap(bi,one_i)
  jump emit(bo,br,bd,bp,bc,bf,next)
block done()
  success:u64 = const() {"value":0}
  ret(success)
end
'''
SINGLE='''block finish(fo:mutbuf,fv:u64)
  zero_f:usize = const() {"value":0}
  jump emit(fo,fv,zero_f)
block emit(eo:mutbuf,ev:u64,ei:usize)
  size_e:usize = const() {"value":8}
  more:bool = compare.lt(ei,size_e)
  branch more emit_byte(eo,ev,ei) done()
block emit_byte(bo:mutbuf,bv:u64,bi:usize)
  idx:u64 = int.cast(bi) {"mode":"wrap"}
  eight_b:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(idx,eight_b)
  raw:u64 = int.shr.checked(bv,shift)
  byte:u8 = int.cast(raw) {"mode":"wrap"}
  _ = buffer.store(bo,bi,byte)
  one_i:usize = const() {"value":1}
  next:usize = int.add.wrap(bi,one_i)
  jump emit(bo,bv,next)
block done()
  success:u64 = const() {"value":0}
  ret(success)
end
'''
def generate(source,generic):
    s=source.decode();assert s.count(IMPORT)==1 and s.count('block finish(')==1
    p=s.index('block finish(');t=GEN if generic else SINGLE
    variables=set(re.findall(r'\b([a-z][a-z0-9_]*):(?:u64|u8|usize|bool|mutbuf)\b',t))
    t=re.sub(r'\b[a-z][a-z0-9_]*\b',lambda m:'out_'+m[0] if m[0] in variables else m[0],t)
    return (s[:p].replace(IMPORT,'')+t).encode()
if __name__=='__main__':
    root=Path(__file__).resolve().parents[1]/'src'
    for stem in ('word_zero_masks','zero_bytemask','word_byte_count_mask'):
        n='linux_sched_supplied_'+stem
        (root/(n+'_stack_alt_v1.hepta')).write_bytes(generate((root/(n+'_v1.hepta')).read_bytes(),stem=='word_zero_masks'))
