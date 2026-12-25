#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Sequential four-position search over already bounded anonymous copied values."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(x):return hashlib.sha256(x).hexdigest()
def generate():
    s=(R/'src/linux_memcmp_sequential4_v1.hepta').read_text()
    assert sha(s.encode())=='da6854ad9cbc55bc0ab7e0943dbd83d9fadf1c08a7eb27e47d15e7deb2fd02ea'
    i=s.index('fn string_scan_v1(');p=s.index('block begin(',i);q=s.index('block found(',p)
    body='''block begin(b_input:readbuf,b_n:usize,b_character:u64,b_mode:u64)
  first:usize = const() {"value":0}
  c_byte:u8 = int.cast(b_character) {"mode":"wrap"}
  inv_mode:u64 = const() {"value":2}
  inv:bool = compare.eq(b_mode,inv_mode)
  jump scan(b_input,b_n,c_byte,b_mode,inv,first)
block scan(s_input:readbuf,s_n:usize,s_character:u8,s_mode:u64,s_inv:bool,s_index:usize)
  four:usize = const() {"value":4}
  rem:usize = int.sub.wrap(s_n,s_index)
  enough:bool = compare.ge(rem,four)
  branch enough lane0(s_input,s_n,s_character,s_mode,s_inv,s_index) tail(s_input,s_n,s_character,s_mode,s_inv,s_index)
'''
    for j in range(4):
        x=f'p{j}';nextblock='scan' if j==3 else f'lane{j+1}'
        body+=f'''block lane{j}({x}_input:readbuf,{x}_n:usize,{x}_c:u8,{x}_mode:u64,{x}_inv:bool,{x}_i:usize)
  {x}_byte:u8 = buffer.load({x}_input,{x}_i)
  {x}_equal:bool = compare.eq({x}_byte,{x}_c)
  {x}_ne:bool = bool.not({x}_equal)
  {x}_hit:bool = select({x}_inv,{x}_ne,{x}_equal)
  {x}_one:usize = const() {{"value":1}}
  {x}_next:usize = int.add.wrap({x}_i,{x}_one)
  branch {x}_hit found({x}_i) {nextblock}({x}_input,{x}_n,{x}_c,{x}_mode,{x}_inv,{x}_next)
'''
    # Retain the original guard, mode and predicate for the single-byte tail, including
    # the exact existing compiled negative mutation anchor.
    body+='''block tail(t_input:readbuf,t_n:usize,t_character:u8,t_mode:u64,t_inv:bool,t_index:usize)
  inside:bool = compare.lt(t_index,t_n)
  branch inside inspect(t_input,t_n,t_character,t_mode,t_inv,t_index) absent(t_n,t_mode)
block inspect(i_input:readbuf,i_n:usize,i_character:u8,i_mode:u64,i_inv:bool,i_index:usize)
  byte:u8 = buffer.load(i_input,i_index)
  equal:bool = compare.eq(byte,i_character)
  not_equal:bool = bool.not(equal)
  not_inverse:bool = bool.not(i_inv)
  forward_hit:bool = bool.and(equal,not_inverse)
  inverse_hit:bool = bool.and(not_equal,i_inv)
  hit:bool = bool.or(forward_hit,inverse_hit)
  branch hit found(i_index) advance(i_input,i_n,i_character,i_mode,i_inv,i_index)
block advance(a_input:readbuf,a_n:usize,a_character:u8,a_mode:u64,a_inv:bool,a_index:usize)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(a_index,one)
  jump tail(a_input,a_n,a_character,a_mode,a_inv,next)
'''
    return s[:p]+body+s[q:]
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_memchr_sequential4_v1.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(sha(s.encode()))
if __name__=='__main__':main()
