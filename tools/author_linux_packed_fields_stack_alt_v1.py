#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-ABI copied fields alternate with compact whole-roster preflight and local value projection."""
import argparse,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];OLD=ROOT/"src/linux_packed_fields_values_v1.hepta";NEW=ROOT/"src/linux_packed_fields_stack_alt_v1.hepta"

VALIDATE='''fn validate(fields:readbuf,psize:u64,usizev:u64) -> (u64) effects(read,trap) entry(start)
block start(fields:readbuf,psize:u64,usizev:u64)
  cap:u64 = const() {"value":4096}
  zero:u64 = const() {"value":0}
  three:u64 = const() {"value":3}
  eight:u64 = const() {"value":8}
  fsize0:usize = buffer.len(fields)
  fsize:u64 = int.cast(fsize0) {"mode":"wrap"}
  pcapok:bool = compare.le(psize,cap)
  ucapok:bool = compare.le(usizev,cap)
  nonzero:bool = compare.gt(psize,zero)
  rem:u64 = bit.and(psize,three)
  aligned:bool = compare.eq(rem,zero)
  enough:bool = compare.ge(fsize,eight)
  a:bool = bool.and(pcapok,ucapok)
  b:bool = bool.and(nonzero,aligned)
  c:bool = bool.and(a,b)
  ok:bool = bool.and(c,enough)
  branch ok header(fields,psize,usizev,fsize) invalid()
block header(h_fields:readbuf,h_psize:u64,h_usize:u64,h_fsize:u64)
  h_zero:u64 = const() {"value":0}
  h_eight:u64 = const() {"value":8}
  h_64:u64 = const() {"value":64}
  h_mask:u64 = const() {"value":65535}
  h_sixteen:u64 = const() {"value":16}
  h_seven:u64 = const() {"value":7}
  h_bad:u64 = const() {"value":9223372036854775808}
  h_header:u64 = call(h_fields,h_zero,h_eight) {"function":"read_le"}
  h_count:u64 = bit.and(h_header,h_mask)
  h_quirks:u64 = int.shr.checked(h_header,h_sixteen)
  h_goodcount:bool = compare.le(h_count,h_64)
  h_goodq:bool = compare.le(h_quirks,h_seven)
  h_m:u64 = int.mul.wrap(h_count,h_eight)
  h_expected:u64 = int.add.wrap(h_m,h_eight)
  h_goodlen:bool = compare.eq(h_expected,h_fsize)
  h_pbits:u64 = int.mul.wrap(h_psize,h_eight)
  h_b:bool = bool.and(h_goodcount,h_goodq)
  h_ok:bool = bool.and(h_b,h_goodlen)
  branch h_ok loop(h_fields,h_pbits,h_usize,h_header,h_eight,h_expected,h_bad) invalid()
block loop(l_fields:readbuf,l_pbits:u64,l_usize:u64,l_header:u64,l_at:u64,l_limit:u64,l_prev:u64)
  l_more:bool = compare.lt(l_at,l_limit)
  branch l_more record(l_fields,l_pbits,l_usize,l_header,l_at,l_limit,l_prev) done(l_header)
block record(r_fields:readbuf,r_pbits:u64,r_usize:u64,r_header:u64,r_at:u64,r_limit:u64,r_prev:u64)
  r_eight:u64 = const() {"value":8}
  r_rec:u64 = call(r_fields,r_at,r_eight) {"function":"read_le"}
  r_shape:bool = call(r_rec,r_pbits,r_usize) {"function":"record_shape"}
  branch r_shape order_record(r_fields,r_pbits,r_usize,r_header,r_at,r_limit,r_prev,r_rec) invalid()
block order_record(o_fields:readbuf,o_pbits:u64,o_usize:u64,o_header:u64,o_at:u64,o_limit:u64,o_prev:u64,o_rec:u64)
  o_eight:u64 = const() {"value":8}
  o_bad:u64 = const() {"value":9223372036854775808}
  o_nextstate:u64 = call(o_rec,o_prev) {"function":"record_order"}
  o_ok:bool = compare.ne(o_nextstate,o_bad)
  o_next:u64 = int.add.wrap(o_at,o_eight)
  branch o_ok loop(o_fields,o_pbits,o_usize,o_header,o_next,o_limit,o_nextstate) invalid()
block invalid()
  i_bad:u64 = const() {"value":9223372036854775808}
  ret(i_bad)
block done(d_header:u64)
  ret(d_header)
end
fn record_shape(rec:u64,pbits:u64,usizev:u64) -> (bool) effects(trap) entry(start)
block start(rec:u64,pbits:u64,usizev:u64)
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  four:u64 = const() {"value":4}
  eight:u64 = const() {"value":8}
  sixteen:u64 = const() {"value":16}
  thirtytwo:u64 = const() {"value":32}
  fortyeight:u64 = const() {"value":48}
  mask:u64 = const() {"value":65535}
  startv:u64 = bit.and(rec,mask)
  s1:u64 = int.shr.checked(rec,sixteen)
  endv:u64 = bit.and(s1,mask)
  s2:u64 = int.shr.checked(rec,thirtytwo)
  off:u64 = bit.and(s2,mask)
  size:u64 = int.shr.checked(rec,fortyeight)
  order:bool = compare.ge(startv,endv)
  inrange:bool = compare.lt(startv,pbits)
  size1:bool = compare.eq(size,one)
  size2:bool = compare.eq(size,two)
  size4:bool = compare.eq(size,four)
  size8:bool = compare.eq(size,eight)
  sizes1:bool = bool.or(size1,size2)
  sizes2:bool = bool.or(size4,size8)
  sizes:bool = bool.or(sizes1,sizes2)
  diff:u64 = int.sub.wrap(startv,endv)
  bits:u64 = int.mul.wrap(size,eight)
  width:bool = compare.lt(diff,bits)
  extent:u64 = int.add.wrap(off,size)
  fits:bool = compare.le(extent,usizev)
  a:bool = bool.and(order,inrange)
  b:bool = bool.and(sizes,width)
  c:bool = bool.and(a,b)
  ok:bool = bool.and(c,fits)
  ret(ok)
end
fn record_order(rec:u64,prev:u64) -> (u64) effects(trap) entry(start)
block start(rec:u64,prev:u64)
  pairmask:u64 = const() {"value":4294967295}
  pair:u64 = bit.and(rec,pairmask)
  bad:u64 = const() {"value":9223372036854775808}
  first:bool = compare.eq(prev,bad)
  branch first done(pair) relation(pair,prev)
block relation(r_pair:u64,r_prev:u64)
  r_zero:u64 = const() {"value":0}
  r_one:u64 = const() {"value":1}
  r_two:u64 = const() {"value":2}
  r_mask:u64 = const() {"value":65535}
  r_sixteen:u64 = const() {"value":16}
  r_thirtytwo:u64 = const() {"value":32}
  r_start:u64 = bit.and(r_pair,r_mask)
  r_shift:u64 = int.shr.checked(r_pair,r_sixteen)
  r_end:u64 = bit.and(r_shift,r_mask)
  r_prev_start:u64 = bit.and(r_prev,r_mask)
  r_prevshift:u64 = int.shr.checked(r_prev,r_sixteen)
  r_prev_end:u64 = bit.and(r_prevshift,r_mask)
  r_dir:u64 = int.shr.checked(r_prev,r_thirtytwo)
  r_asc:bool = compare.gt(r_end,r_prev_start)
  r_desc:bool = compare.lt(r_start,r_prev_end)
  r_disjoint:bool = bool.or(r_asc,r_desc)
  r_newdir:u64 = select(r_asc,r_one,r_two)
  r_empty:bool = compare.eq(r_dir,r_zero)
  r_same:bool = compare.eq(r_dir,r_newdir)
  r_dir_ok:bool = bool.or(r_empty,r_same)
  r_ok:bool = bool.and(r_disjoint,r_dir_ok)
  r_d:u64 = int.shl.checked(r_newdir,r_thirtytwo)
  r_result:u64 = bit.or(r_pair,r_d)
  branch r_ok done(r_result) invalid()
block done(d_result:u64)
  ret(d_result)
block invalid()
  i_bad:u64 = const() {"value":9223372036854775808}
  ret(i_bad)
end
'''

# Same bit projection as old pack, but entire descriptor roster is already
# checked and the multiple-of-four byte view removes partial-group ambiguity.
WRITE='''fn write_bits(input:mutbuf,value:u64,startbit:u64,endbit:u64,quirks:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:mutbuf,value:u64,startbit:u64,endbit:u64,quirks:u64)
  zero:u64 = const() {"value":0}
  one:u64 = const() {"value":1}
  size0:usize = buffer.len(input)
  size:u64 = int.cast(size0) {"mode":"wrap"}
  diff:u64 = int.sub.wrap(startbit,endbit)
  width:u64 = int.add.wrap(diff,one)
  jump loop(input,size,value,endbit,width,quirks,zero)
block loop(l_input:mutbuf,l_size:u64,l_value:u64,l_end:u64,l_width:u64,l_quirks:u64,l_i:u64)
  l_more:bool = compare.lt(l_i,l_width)
  branch l_more write_bit(l_input,l_size,l_value,l_end,l_width,l_quirks,l_i) done()
block write_bit(w_input:mutbuf,w_size:u64,w_value:u64,w_end:u64,w_width:u64,w_quirks:u64,w_i:u64)
  w_one:u64 = const() {"value":1}
  w_three:u64 = const() {"value":3}
  w_255:u64 = const() {"value":255}
  w_logical:u64 = int.add.wrap(w_end,w_i)
  w_box:u64 = int.shr.checked(w_logical,w_three)
  w_addr0:u64 = call(w_box,w_size,w_quirks) {"function":"box_addr"}
  w_bit:u64 = call(w_logical,w_quirks) {"function":"physical_bit"}
  w_addr:usize = int.cast(w_addr0) {"mode":"wrap"}
  w_mask:u64 = int.shl.checked(w_one,w_bit)
  w_inverse:u64 = bit.xor(w_mask,w_255)
  w_view:readbuf = borrow.read(w_input)
  w_old8:u8 = buffer.load(w_view,w_addr)
  _ = loan.end(w_view)
  w_old:u64 = int.cast(w_old8) {"mode":"wrap"}
  w_clear:u64 = bit.and(w_old,w_inverse)
  w_shifted:u64 = int.shr.checked(w_value,w_i)
  w_bit_value:u64 = bit.and(w_shifted,w_one)
  w_set:u64 = int.shl.checked(w_bit_value,w_bit)
  w_combined:u64 = bit.or(w_clear,w_set)
  w_new8:u8 = int.cast(w_combined) {"mode":"wrap"}
  _ = buffer.store(w_input,w_addr,w_new8)
  w_next:u64 = int.add.wrap(w_i,w_one)
  jump loop(w_input,w_size,w_value,w_end,w_width,w_quirks,w_next)
block done()
  d_zero:u64 = const() {"value":0}
  ret(d_zero)
end
'''

BOX4='''fn box_addr(box:u64,size:u64,quirks:u64) -> (u64) effects(trap) entry(start)
block start(box:u64,size:u64,quirks:u64)
  zero:u64 = const() {"value":0}
  two:u64 = const() {"value":2}
  three:u64 = const() {"value":3}
  four:u64 = const() {"value":4}
  outermask:u64 = const() {"value":18446744073709551612}
  front:u64 = bit.and(box,outermask)
  inner:u64 = bit.and(box,three)
  tmp:u64 = int.sub.wrap(size,front)
  back:u64 = int.sub.wrap(tmp,four)
  lsw_bit:u64 = bit.and(quirks,four)
  lsw:bool = compare.ne(lsw_bit,zero)
  offset:u64 = select(lsw,front,back)
  tail:u64 = int.sub.wrap(three,inner)
  le_bit:u64 = bit.and(quirks,two)
  little:bool = compare.ne(le_bit,zero)
  chosen:u64 = select(little,inner,tail)
  result:u64 = int.add.wrap(offset,chosen)
  ret(result)
end
'''

def split_entry(src,kind):
    name="native_linux_"+kind+"_fields_values_v1"
    start=src.index('fn '+name+'(');end=src.index('\nfn ',start+3)+1
    old=src[start:end];loop=old[old.index('block loop('):]
    inv=loop.index('block invalid()');endinv=loop.index('block done()',inv)
    loop=loop[:inv]+loop[endinv:]
    ptype,vtype=('mutbuf','readbuf') if kind=='pack' else ('readbuf','mutbuf')
    params=f'pbuf:{ptype},values:{vtype},fields:readbuf'
    wrapper=f'''fn {name}({params}) -> (u64) effects(read,write,trap) entry(start)
block start({params})
  psize0:usize = buffer.len(pbuf)
  usize0:usize = buffer.len(values)
  psize:u64 = int.cast(psize0) {{"mode":"wrap"}}
  usizev:u64 = int.cast(usize0) {{"mode":"wrap"}}
  header:u64 = call(fields,psize,usizev) {{"function":"validate"}}
  bad:u64 = const() {{"value":9223372036854775808}}
  ok:bool = compare.ne(header,bad)
  branch ok work(pbuf,values,fields,header) invalid()
block work(w_pbuf:{ptype},w_values:{vtype},w_fields:readbuf,w_header:u64)
  w_result:u64 = call(w_pbuf,w_values,w_fields,w_header) {{"function":"apply_{kind}"}}
  ret(w_result)
block invalid()
  i_bad:u64 = const() {{"value":9223372036854775808}}
  ret(i_bad)
end
fn apply_{kind}({params},header:u64) -> (u64) effects(read,write,trap) entry(start)
block start({params},header:u64)
  mask:u64 = const() {{"value":65535}}
  sixteen:u64 = const() {{"value":16}}
  zero:u64 = const() {{"value":0}}
  count:u64 = bit.and(header,mask)
  quirks:u64 = int.shr.checked(header,sixteen)
  jump loop(pbuf,values,fields,count,quirks,zero)
'''
    return src[:start]+wrapper+loop+src[end:]

def inline_position(src,prefix):
    # Full four-byte groups only (entire descriptor validation precedes this).
    # Same mapping as BOX4 and physical_bit, in the two ordinary bit loops.
    old=f'''  {prefix}_addr0:u64 = call({prefix}_box,{prefix}_size,{prefix}_quirks) {{"function":"box_addr"}}
  {prefix}_bit:u64 = call({prefix}_logical,{prefix}_quirks) {{"function":"physical_bit"}}
'''
    new=f'''  {prefix}_poszero:u64 = const() {{"value":0}}
  {prefix}_postwo:u64 = const() {{"value":2}}
  {prefix}_posfour:u64 = const() {{"value":4}}
  {prefix}_posseven:u64 = const() {{"value":7}}
  {prefix}_outermask:u64 = const() {{"value":18446744073709551612}}
  {prefix}_front:u64 = bit.and({prefix}_box,{prefix}_outermask)
  {prefix}_inner:u64 = bit.and({prefix}_box,{prefix}_three)
  {prefix}_tmp:u64 = int.sub.wrap({prefix}_size,{prefix}_front)
  {prefix}_back:u64 = int.sub.wrap({prefix}_tmp,{prefix}_posfour)
  {prefix}_lswb:u64 = bit.and({prefix}_quirks,{prefix}_posfour)
  {prefix}_lsw:bool = compare.ne({prefix}_lswb,{prefix}_poszero)
  {prefix}_base:u64 = select({prefix}_lsw,{prefix}_front,{prefix}_back)
  {prefix}_tail:u64 = int.sub.wrap({prefix}_three,{prefix}_inner)
  {prefix}_leb:u64 = bit.and({prefix}_quirks,{prefix}_postwo)
  {prefix}_le:bool = compare.ne({prefix}_leb,{prefix}_poszero)
  {prefix}_chosen:u64 = select({prefix}_le,{prefix}_inner,{prefix}_tail)
  {prefix}_addr0:u64 = int.add.wrap({prefix}_base,{prefix}_chosen)
  {prefix}_bit0:u64 = bit.and({prefix}_logical,{prefix}_posseven)
  {prefix}_reverse:u64 = int.sub.wrap({prefix}_posseven,{prefix}_bit0)
  {prefix}_rightb:u64 = bit.and({prefix}_quirks,{prefix}_one)
  {prefix}_right:bool = compare.ne({prefix}_rightb,{prefix}_poszero)
  {prefix}_bit:u64 = select({prefix}_right,{prefix}_reverse,{prefix}_bit0)
'''
    assert src.count(old)==1
    return src.replace(old,new)

def generate():
    raw=OLD.read_bytes();assert hashlib.sha256(raw).hexdigest()=="1ce73ea43ed69e342c3605f575648de09adfaa04f617078bac9b0f12be177bb6"
    s=raw.decode();a=s.index('fn validate(');b=s.index('fn read_le(');s=s[:a]+VALIDATE+s[b:]
    line='import native_linux_pack_u64_values_v1(mutbuf,u64,u64,u64,u64) -> (u64) effects(read,write,trap)\n'
    assert s.count(line)==1;s=s.replace(line,'');assert s.count('"function":"native_linux_pack_u64_values_v1"')==1
    s=s.replace('"function":"native_linux_pack_u64_values_v1"','"function":"write_bits"')
    pos=s.index('fn box_addr(');end=s.index('fn physical_bit(');s=s[:pos]+WRITE+BOX4+s[end:]
    s=split_entry(s,'pack');s=split_entry(s,'unpack')
    s=inline_position(s,'t');s=inline_position(s,'w')
    assert '"function":"box_addr"' not in s and '"function":"physical_bit"' not in s
    s=s[:s.index('fn box_addr(')]
    return s.encode()

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");a=p.parse_args();r=generate()
    if a.check:assert NEW.read_bytes()==r
    else:NEW.write_bytes(r)
    print(hashlib.sha256(r).hexdigest())
