#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent same-ABI ordinary fixed signed32 sort using simpler top-down value heap."""
import argparse,hashlib,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];OLD=ROOT/"src/linux_sort_s32_values_v1.hepta";NEW=ROOT/"src/linux_sort_s32_stack_alt_v1.hepta"
def sha(b):return hashlib.sha256(b).hexdigest()

BODY='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_sort_s32_values_v1)
fn native_linux_sort_s32_values_v1(input:mutbuf,count:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:mutbuf,count:u64)
  two:u64 = const() {"value":2}
  trivial:bool = compare.lt(count,two)
  branch trivial done() preflight(input,count)
block preflight(p_input:mutbuf,p_n:u64)
  p_cap:u64 = const() {"value":8192}
  p_capbytes:u64 = const() {"value":32768}
  p_four:u64 = const() {"value":4}
  p_one:u64 = const() {"value":1}
  p_extent0:usize = buffer.len(p_input)
  p_extent:u64 = int.cast(p_extent0) {"mode":"wrap"}
  p_need:u64 = int.mul.wrap(p_n,p_four)
  p_countok:bool = compare.le(p_n,p_cap)
  p_extentok:bool = compare.le(p_extent,p_capbytes)
  p_enough:bool = compare.ge(p_extent,p_need)
  p_bounds:bool = bool.and(p_countok,p_extentok)
  p_ok:bool = bool.and(p_bounds,p_enough)
  p_start:u64 = int.shr.checked(p_n,p_one)
  branch p_ok build(p_input,p_n,p_start) invalid()
block build(b_input:mutbuf,b_n:u64,b_left:u64)
  b_zero:u64 = const() {"value":0}
  b_more:bool = compare.ne(b_left,b_zero)
  branch b_more build_next(b_input,b_n,b_left) extract(b_input,b_n)
block build_next(bn_input:mutbuf,bn_n:u64,bn_left:u64)
  bn_one:u64 = const() {"value":1}
  bn_pos:u64 = int.sub.wrap(bn_left,bn_one)
  bn_step:u64 = call(bn_input,bn_n,bn_pos) {"function":"down"}
  jump build(bn_input,bn_n,bn_pos)
block extract(e_input:mutbuf,e_n:u64)
  e_one:u64 = const() {"value":1}
  e_more:bool = compare.gt(e_n,e_one)
  branch e_more extract_next(e_input,e_n) done()
block extract_next(en_input:mutbuf,en_n:u64)
  en_one:u64 = const() {"value":1}
  en_zero:u64 = const() {"value":0}
  en_next:u64 = int.sub.wrap(en_n,en_one)
  en_swap:u64 = call(en_input,en_zero,en_next) {"function":"swap"}
  en_down:u64 = call(en_input,en_next,en_zero) {"function":"down"}
  jump extract(en_input,en_next)
block done()
  d_zero:u64 = const() {"value":0}
  ret(d_zero)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn down(input:mutbuf,n:u64,pos:u64) -> (u64) effects(read,write,trap) entry(start)
block start(input:mutbuf,n:u64,pos:u64)
  jump loop(input,n,pos)
block loop(l_input:mutbuf,l_n:u64,l_pos:u64)
  l_one:u64 = const() {"value":1}
  l_twice:u64 = int.add.wrap(l_pos,l_pos)
  l_left:u64 = int.add.wrap(l_twice,l_one)
  l_right:u64 = int.add.wrap(l_left,l_one)
  l_has:bool = compare.lt(l_left,l_n)
  branch l_has children(l_input,l_n,l_pos,l_left,l_right) done()
block children(c_input:mutbuf,c_n:u64,c_pos:u64,c_left:u64,c_right:u64)
  c_both:bool = compare.lt(c_right,c_n)
  branch c_both choose(c_input,c_n,c_pos,c_left,c_right) ordered(c_input,c_n,c_pos,c_left)
block choose(ch_input:mutbuf,ch_n:u64,ch_pos:u64,ch_left:u64,ch_right:u64)
  ch_less:bool = call(ch_input,ch_left,ch_right) {"function":"less"}
  ch_best:u64 = select(ch_less,ch_right,ch_left)
  jump ordered(ch_input,ch_n,ch_pos,ch_best)
block ordered(o_input:mutbuf,o_n:u64,o_pos:u64,o_best:u64)
  o_less:bool = call(o_input,o_pos,o_best) {"function":"less"}
  branch o_less exchange(o_input,o_n,o_pos,o_best) done()
block exchange(x_input:mutbuf,x_n:u64,x_pos:u64,x_best:u64)
  x_swap:u64 = call(x_input,x_pos,x_best) {"function":"swap"}
  jump loop(x_input,x_n,x_best)
block done()
  zero:u64 = const() {"value":0}
  ret(zero)
end
fn less(input:mutbuf,a:u64,b:u64) -> (bool) effects(read,trap) entry(start)
block start(input:mutbuf,a:u64,b:u64)
  four:u64 = const() {"value":4}
  three:u64 = const() {"value":3}
  ao:u64 = int.mul.wrap(a,four)
  bo:u64 = int.mul.wrap(b,four)
  jump loop(input,ao,bo,three)
block loop(l_input:mutbuf,l_a:u64,l_b:u64,l_i:u64)
  l_three:u64 = const() {"value":3}
  l_zero:u64 = const() {"value":0}
  l_128:u64 = const() {"value":128}
  l_offa:u64 = int.add.wrap(l_a,l_i)
  l_offb:u64 = int.add.wrap(l_b,l_i)
  l_aa:usize = int.cast(l_offa) {"mode":"wrap"}
  l_bb:usize = int.cast(l_offb) {"mode":"wrap"}
  l_view:readbuf = borrow.read(l_input)
  l_x8:u8 = buffer.load(l_view,l_aa)
  l_y8:u8 = buffer.load(l_view,l_bb)
  _ = loan.end(l_view)
  l_x:u64 = int.cast(l_x8) {"mode":"wrap"}
  l_y:u64 = int.cast(l_y8) {"mode":"wrap"}
  l_high:bool = compare.eq(l_i,l_three)
  l_mask:u64 = select(l_high,l_128,l_zero)
  l_xo:u64 = bit.xor(l_x,l_mask)
  l_yo:u64 = bit.xor(l_y,l_mask)
  l_eq:bool = compare.eq(l_xo,l_yo)
  l_more:bool = compare.ne(l_i,l_zero)
  l_again:bool = bool.and(l_eq,l_more)
  l_lower:bool = compare.lt(l_xo,l_yo)
  branch l_again next(l_input,l_a,l_b,l_i) done(l_lower)
block next(n_input:mutbuf,n_a:u64,n_b:u64,n_i:u64)
  n_one:u64 = const() {"value":1}
  n_prev:u64 = int.sub.wrap(n_i,n_one)
  jump loop(n_input,n_a,n_b,n_prev)
block done(d_result:bool)
  ret(d_result)
end
'''

def generate():
    raw=OLD.read_bytes();assert sha(raw)=="20600a3fcbae3da75d2aaa7817daf5b9d7b1925030e7f9c92ab06a52766ee96e"
    parts=re.split(r"(?=^fn )",raw.decode(),flags=re.M)
    swap=[x for x in parts if x.startswith("fn swap(")];assert len(swap)==1
    return (BODY+swap[0].rstrip()+"\n").encode()
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");a=p.parse_args();r=generate()
    if a.check:assert NEW.read_bytes()==r
    else:NEW.write_bytes(r)
    print(sha(r))
