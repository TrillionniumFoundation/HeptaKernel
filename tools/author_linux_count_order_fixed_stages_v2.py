#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original anonymous integer ceil-log2 count, direct fixed bit-length stages."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def generate():
    s=(R/'src/linux_count_order_values_v1.hepta').read_text()
    assert sha(s.encode())=='949bc761245f3897f84d70d585d944f374a00b2618f648770d9ba7c5edb48f3b'
    for width,shifts in [(32,(16,8,4,2,1)),(64,(32,16,8,4,2,1))]:
        imp=f'import native_linux_fls{width}_v1(u64) -> (u64) effects(trap)\n';assert s.count(imp)==1;s=s.replace(imp,'')
        i=s.index(f'fn native_linux_count_order{width}_value_v1(');j=s.index('block compute(',i);e=s.index('end\n',j)
        body='''block compute(x:u64)
  one:u64 = const() {"value":1}
  prev:u64 = int.sub.wrap(x,one)
  rz:u64 = const() {"value":0}
  live:bool = compare.ne(prev,rz)
  branch live stages(prev) result_zero()
block result_zero()
  zz:u64 = const() {"value":0}
  ret(zz)
block stages(w0:u64)
  z0:u64 = const() {"value":0}
  idx0:u64 = const() {"value":1}
'''
        for n,k in enumerate(shifts):
            body+=f'''  k{n}:u64 = const() {{"value":{k}}}
  u{n}:u64 = int.shr.checked(w{n},k{n})
  take{n}:bool = compare.ne(u{n},z0)
  w{n+1}:u64 = select(take{n},u{n},w{n})
  delta{n}:u64 = select(take{n},k{n},z0)
  idx{n+1}:u64 = int.add.wrap(idx{n},delta{n})
'''
        body+=f'  ret(idx{len(shifts)})\n'
        s=s[:j]+body+s[e:]
    return s
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_count_order_fixed_stages_v2.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(sha(s.encode()))
if __name__=='__main__':main()
