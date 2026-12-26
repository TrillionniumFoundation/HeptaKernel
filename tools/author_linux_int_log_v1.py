#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Emit HIA intlog native candidate with a balanced constant lookup tree."""
import re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def source():
    raw=(ROOT/'tests/linux_reference/int_log_locked/lib/math/int_log.c').read_text()
    vals=[int(v,16) for v in re.findall(r'0x[0-9a-f]+',raw.split('static const unsigned short logtable[256] = {')[1].split('};')[0])]
    assert len(vals)==256
    s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_intlog2_scalar_v1,native_linux_intlog10_scalar_v1,native_linux_int_log_v1)
fn native_linux_intlog2_scalar_v1(value:u32) -> (u32) effects(trap) entry(start)
block start(value:u32)
  w:u64 = int.cast(value) {"mode":"wrap"}
  zero:u64 = const() {"value":0}
  empty:bool = compare.eq(w,zero)
  msb:u64 = const() {"value":31}
  branch empty zero_result() normalize(w,msb)
block zero_result()
  zr:u32 = const() {"value":0}
  ret(zr)
block normalize(nv:u64,nm:u64)
  top:u64 = const() {"value":2147483648}
  more:bool = compare.lt(nv,top)
  branch more shift(nv,nm) interpolate(nv,nm)
block shift(sv:u64,sm:u64)
  one:u64 = const() {"value":1}
  shifted:u64 = int.shl.checked(sv,one)
  next_m:u64 = int.sub.wrap(sm,one)
  jump normalize(shifted,next_m)
block interpolate(iv:u64,im:u64)
  bits23:u64 = const() {"value":23}
  high:u64 = int.shr.checked(iv,bits23)
  mask8:u64 = const() {"value":255}
  idx:u64 = bit.and(high,mask8)
  table0:u64 = call(idx) {"function":"log_table"}
  one_i:u64 = const() {"value":1}
  next_raw:u64 = int.add.wrap(idx,one_i)
  next_idx:u64 = bit.and(next_raw,mask8)
  table1:u64 = call(next_idx) {"function":"log_table"}
  delta_raw:u64 = int.sub.wrap(table1,table0)
  mask16:u64 = const() {"value":65535}
  delta:u64 = bit.and(delta_raw,mask16)
  mask23:u64 = const() {"value":8388607}
  low:u64 = bit.and(iv,mask23)
  product:u64 = int.mul.wrap(low,delta)
  bits15:u64 = const() {"value":15}
  interpolation:u64 = int.shr.checked(product,bits15)
  bits24:u64 = const() {"value":24}
  integral:u64 = int.shl.checked(im,bits24)
  bits8:u64 = const() {"value":8}
  table_scaled:u64 = int.shl.checked(table0,bits8)
  sum:u64 = int.add.wrap(integral,table_scaled)
  total:u64 = int.add.wrap(sum,interpolation)
  result:u32 = int.cast(total) {"mode":"wrap"}
  ret(result)
end
fn native_linux_intlog10_scalar_v1(value:u32) -> (u32) effects(trap) entry(start)
block start(value:u32)
  l2:u32 = call(value) {"function":"native_linux_intlog2_scalar_v1"}
  logwide:u64 = int.cast(l2) {"mode":"wrap"}
  coefficient:u64 = const() {"value":646456993}
  prod:u64 = int.mul.wrap(logwide,coefficient)
  shift:u64 = const() {"value":31}
  q:u64 = int.shr.checked(prod,shift)
  result:u32 = int.cast(q) {"mode":"wrap"}
  ret(result)
end
fn native_linux_int_log_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  wanti:usize = const() {"value":8}
  wanto:usize = const() {"value":24}
  iok:bool = compare.eq(il,wanti)
  ook:bool = compare.eq(ol,wanto)
  both:bool = bool.and(iok,ook)
  branch both parse(input,output) invalid()
block parse(pi:readbuf,po:mutbuf)
  offset:u64 = const() {"value":0}
  val:u64 = call(pi,offset) {"function":"log_read"}
  max:u64 = const() {"value":4294967295}
  good:bool = compare.le(val,max)
  branch good evaluate(po,val) invalid()
block evaluate(eo:mutbuf,ev:u64)
  v32:u32 = int.cast(ev) {"mode":"wrap"}
  log2:u32 = call(v32) {"function":"native_linux_intlog2_scalar_v1"}
  log10:u32 = call(v32) {"function":"native_linux_intlog10_scalar_v1"}
  l2:u64 = int.cast(log2) {"mode":"wrap"}
  l10:u64 = int.cast(log10) {"mode":"wrap"}
  zero:u64 = const() {"value":0}
  iszero:bool = compare.eq(ev,zero)
  two:u64 = const() {"value":2}
  branch iszero write(eo,l2,l10,two) write(eo,l2,l10,zero)
block write(wo:mutbuf,w2:u64,w10:u64,warnings:u64)
  o0:u64 = const() {"value":0}
  o8:u64 = const() {"value":8}
  o16:u64 = const() {"value":16}
  x0:u32 = call(wo,o0,w2) {"function":"log_write"}
  x1:u32 = call(wo,o8,w10) {"function":"log_write"}
  x2:u32 = call(wo,o16,warnings) {"function":"log_write"}
  ret(o0)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn log_table(index:u64) -> (u64) effects(trap) entry(start)
block start(index:u64)
  jump n_0_64(index)
'''
    def node(lo,hi):
        nonlocal s
        name=f'{lo}_{hi}'
        s+=f'block n_{name}(i_{name}:u64)\n'
        if hi-lo==1:
            packed=sum(vals[lo*4+j]<<(16*j) for j in range(4))
            s+=f'  packed_{name}:u64 = const() {{"value":{packed}}}\n  jump unpack(i_{name},packed_{name})\n'
        else:
            mid=(lo+hi)//2
            s+=f'  threshold_{name}:u64 = const() {{"value":{mid*4}}}\n  lt_{name}:bool = compare.lt(i_{name},threshold_{name})\n  branch lt_{name} n_{lo}_{mid}(i_{name}) n_{mid}_{hi}(i_{name})\n'
            node(lo,mid)
            node(mid,hi)
    node(0,64)
    s+='''block unpack(ui:u64,up:u64)
  three:u64 = const() {"value":3}
  lane:u64 = bit.and(ui,three)
  sixteen:u64 = const() {"value":16}
  shift_bits:u64 = int.mul.wrap(lane,sixteen)
  shifted_table:u64 = int.shr.checked(up,shift_bits)
  table_mask:u64 = const() {"value":65535}
  result_table:u64 = bit.and(shifted_table,table_mask)
  ret(result_table)
end
'''
    # Self-contained ordinary little endian buffers, copied mechanically from the tested math primitive.
    helpers=(ROOT/'src/linux_int_pow_v1.hepta').read_text().split('fn pow_read(',1)[1]
    return s+'fn log_read('+helpers.replace('pow_write','log_write')
if __name__=='__main__':
    print(source(),end='')
