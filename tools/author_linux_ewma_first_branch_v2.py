#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore original conditional arithmetic for anonymous supplied EWMA integers."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
PINS={'linux_ewma_copied_values_v1':'e1900805c732363cbd99184fdf8c2016df98db49950934d4700a510765c39421','linux_ewma_ilp32_copied_values_v1':'10813b3f1f5766e5b1ba87b1a2a9094337d20454f2fac389cad74ffbdd0aad1f'}
def generate(name):
    b=(R/'src'/(name+'.hepta')).read_bytes();assert hashlib.sha256(b).hexdigest()==PINS[name];s=b.decode()
    if 'ilp32' in name:
        before='''  shifted:u64 = int.shl.checked(ii,w)
  decay:u64 = int.sub.wrap(shifted,ii)
  raw_num:u64 = int.add.wrap(decay,scaled)
  numerator:u64 = bit.and(raw_num,mask)
  mix:u64 = int.shr.checked(numerator,w)
  result:u64 = select(first,scaled,mix)
  ret(result)
'''
        after='''  branch first initial(scaled) update(ii,scaled,w,mask)
block initial(iv:u64)
  ret(iv)
block update(ii2:u64,scaled2:u64,w2:u64,mask2:u64)
  shifted:u64 = int.shl.checked(ii2,w2)
  decay:u64 = int.sub.wrap(shifted,ii2)
  raw_num:u64 = int.add.wrap(decay,scaled2)
  numerator:u64 = bit.and(raw_num,mask2)
  mix:u64 = int.shr.checked(numerator,w2)
  ret(mix)
'''
    else:
        before='''  shifted:u64 = int.shl.checked(i,w)
  decay:u64 = int.sub.wrap(shifted,i)
  numerator:u64 = int.add.wrap(decay,scaled)
  mix:u64 = int.shr.checked(numerator,w)
  result:u64 = select(first,scaled,mix)
  ret(result)
'''
        after='''  branch first initial(scaled) update(i,scaled,w)
block initial(iv:u64)
  ret(iv)
block update(i2:u64,scaled2:u64,w2:u64)
  shifted:u64 = int.shl.checked(i2,w2)
  decay:u64 = int.sub.wrap(shifted,i2)
  numerator:u64 = int.add.wrap(decay,scaled2)
  mix:u64 = int.shr.checked(numerator,w2)
  ret(mix)
'''
    assert s.count(before)==1;return s.replace(before,after)
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
    for name in PINS:
        s=generate(name);f=R/'src'/(name.replace('copied_values_v1','first_branch_v2')+'.hepta')
        if a.check:assert f.read_text()==s
        else:f.write_text(s)
        print(f.name,hashlib.sha256(s.encode()).hexdigest())
if __name__=='__main__':main()
