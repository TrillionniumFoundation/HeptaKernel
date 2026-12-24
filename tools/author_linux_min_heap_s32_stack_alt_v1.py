#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent same-ABI min/max numeric array stack candidate; preserve original sift/tie logic."""
import argparse,hashlib,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OLD=ROOT/"src/linux_min_heap_s32_values_v1.hepta";SORT=ROOT/"src/linux_sort_s32_values_v1.hepta"
NEW=ROOT/"src/linux_min_heap_s32_stack_alt_v1.hepta"
def sha(x):return hashlib.sha256(x).hexdigest()

LESS='''fn less(input:mutbuf,a:u64,b:u64,mode:u64) -> (bool) effects(read,trap) entry(start)
block start(input:mutbuf,a:u64,b:u64,mode:u64)
  four:u64 = const() {"value":4}
  three:u64 = const() {"value":3}
  ao:u64 = int.mul.wrap(a,four)
  bo:u64 = int.mul.wrap(b,four)
  jump loop(input,ao,bo,three,mode)
block loop(l_input:mutbuf,l_a:u64,l_b:u64,l_i:u64,l_mode:u64)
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
  l_higher:bool = compare.gt(l_xo,l_yo)
  l_min:bool = compare.eq(l_mode,l_zero)
  l_result:bool = select(l_min,l_lower,l_higher)
  branch l_again next(l_input,l_a,l_b,l_i,l_mode) done(l_result)
block next(n_input:mutbuf,n_a:u64,n_b:u64,n_i:u64,n_mode:u64)
  n_one:u64 = const() {"value":1}
  n_prev:u64 = int.sub.wrap(n_i,n_one)
  jump loop(n_input,n_a,n_b,n_prev,n_mode)
block done(d_result:bool)
  ret(d_result)
end'''

GET='''fn get_value(input:mutbuf,idx:u64) -> (u64) effects(read,trap) entry(start)
block start(input:mutbuf,idx:u64)
  four:u64 = const() {"value":4}
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  three:u64 = const() {"value":3}
  eight:u64 = const() {"value":8}
  sixteen:u64 = const() {"value":16}
  twentyfour:u64 = const() {"value":24}
  at:u64 = int.mul.wrap(idx,four)
  a1:u64 = int.add.wrap(at,one)
  a2:u64 = int.add.wrap(at,two)
  a3:u64 = int.add.wrap(at,three)
  p0:usize = int.cast(at) {"mode":"wrap"}
  p1:usize = int.cast(a1) {"mode":"wrap"}
  p2:usize = int.cast(a2) {"mode":"wrap"}
  p3:usize = int.cast(a3) {"mode":"wrap"}
  view:readbuf = borrow.read(input)
  b0:u8 = buffer.load(view,p0)
  b1:u8 = buffer.load(view,p1)
  b2:u8 = buffer.load(view,p2)
  b3:u8 = buffer.load(view,p3)
  _ = loan.end(view)
  v0:u64 = int.cast(b0) {"mode":"wrap"}
  v1:u64 = int.cast(b1) {"mode":"wrap"}
  v2:u64 = int.cast(b2) {"mode":"wrap"}
  v3:u64 = int.cast(b3) {"mode":"wrap"}
  s1:u64 = int.shl.checked(v1,eight)
  s2:u64 = int.shl.checked(v2,sixteen)
  s3:u64 = int.shl.checked(v3,twentyfour)
  a:u64 = bit.or(v0,s1)
  b:u64 = bit.or(s2,s3)
  result:u64 = bit.or(a,b)
  ret(result)
end'''

def funcs(s):
    parts=re.split(r"(?=^fn )",s,flags=re.M)
    return parts[0],[(re.match(r"fn (\w+)\(",p).group(1),p.rstrip()+"\n") for p in parts[1:]]

def generate():
    raw=OLD.read_bytes();sr=SORT.read_bytes()
    assert sha(raw)=="4a4ffdac0782e5be0d1582fd7e87196baf66f04097fa002909cd17221b6495f3"
    assert sha(sr)=="20600a3fcbae3da75d2aaa7817daf5b9d7b1925030e7f9c92ab06a52766ee96e"
    prefix,fs=funcs(raw.decode());_,sortfs=funcs(sr.decode());swap=dict(sortfs)["swap"]
    changes={"less":LESS+"\n","get_value":GET+"\n","swap":swap}
    assert {"less","get_value","swap","read32"}<=set(dict(fs))
    out=prefix+"".join(changes.get(k,v) for k,v in fs if k!="read32")
    assert '"function":"read32"' not in out
    return out.encode()

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");a=p.parse_args();r=generate()
    if a.check:assert NEW.read_bytes()==r
    else:NEW.write_bytes(r)
    print(sha(r))
