#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Unroll only ordinary bounded memcmp; preserve the original first unequal-byte return/read order."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(x):return hashlib.sha256(x).hexdigest()
def generate():
    s=(R/'src/linux_string_nul_scan_unrolled_v1.hepta').read_text()
    assert sha(s.encode())=='2cb3ed9b60d90c449c0ef5893ce3f81346e365a38b56a985c41fda6039722c40'
    i=s.index('fn native_linux_memcmp_v1(')
    p=s.index('block scan(',i);q=s.index('block difference(',p)
    body='''block scan(s_left:readbuf,s_right:readbuf,s_n:usize,s_index:usize)
  four:usize = const() {"value":4}
  remaining:usize = int.sub.wrap(s_n,s_index)
  group:bool = compare.ge(remaining,four)
  branch group lane0(s_left,s_right,s_n,s_index) tail(s_left,s_right,s_n,s_index)
'''
    for j in range(4):
        x=f'l{j}'
        dst='scan' if j==3 else f'lane{j+1}'
        body+=f'''block lane{j}({x}_l:readbuf,{x}_r:readbuf,{x}_n:usize,{x}_i:usize)
  {x}_one:usize = const() {{"value":1}}
  {x}_a:u8 = buffer.load({x}_l,{x}_i)
  {x}_b:u8 = buffer.load({x}_r,{x}_i)
  {x}_same:bool = compare.eq({x}_a,{x}_b)
  {x}_next:usize = int.add.wrap({x}_i,{x}_one)
  branch {x}_same {dst}({x}_l,{x}_r,{x}_n,{x}_next) difference({x}_a,{x}_b)
'''
    body+='''block tail(t_left:readbuf,t_right:readbuf,t_n:usize,t_index:usize)
  t_inside:bool = compare.lt(t_index,t_n)
  branch t_inside inspect(t_left,t_right,t_n,t_index) equal()
block inspect(i_left:readbuf,i_right:readbuf,i_n:usize,i_index:usize)
  l_byte:u8 = buffer.load(i_left,i_index)
  r_byte:u8 = buffer.load(i_right,i_index)
  same:bool = compare.eq(l_byte,r_byte)
  branch same advance(i_left,i_right,i_n,i_index) difference(l_byte,r_byte)
block advance(a_left:readbuf,a_right:readbuf,a_n:usize,a_index:usize)
  one:usize = const() {"value":1}
  next:usize = int.add.wrap(a_index,one)
  jump tail(a_left,a_right,a_n,next)
'''
    return s[:p]+body+s[q:]
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
    s=generate();f=R/'src/linux_memcmp_sequential4_v1.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(sha(s.encode()))
if __name__=='__main__':main()
