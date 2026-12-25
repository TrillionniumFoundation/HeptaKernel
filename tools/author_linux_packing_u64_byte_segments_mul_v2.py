#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Alternative fixed unsigned byte reflection within the already validated scalar segment map."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def generate():
    s=(R/'src/linux_packing_u64_byte_segments_v1.hepta').read_text()
    assert sha(s.encode())=='03463416310ef6cff97a3ee3ef8407a7dea766661e73950382bb0858e4c2e61c'
    for prefix,out,inp in [('w','w_revp','w_logpiece'),('t','t_rev','t_phys')]:
        a=f'  {out}:u64 = call({inp}) {{"function":"reverse8"}}\n'
        p=f'{prefix}_r'
        # all unsigned intermediates fit in 36 bits for an 8-bit input.
        text=''
        for j,n in [('a',0x0802),('b',0x22110),('c',0x8020),('d',0x88440),('e',0x10101),('s',16)]:
            text+=f'  {p}{j}:u64 = const() {{"value":{n}}}\n'
        byte_mask='w_255' if prefix=='w' else 't_rbyte'
        if prefix=='t':text+=f'  {byte_mask}:u64 = const() {{"value":255}}\n'
        text+=f'''  {p}m1:u64 = int.mul.wrap({inp},{p}a)
  {p}m2:u64 = int.mul.wrap({inp},{p}c)
  {p}a1:u64 = bit.and({p}m1,{p}b)
  {p}a2:u64 = bit.and({p}m2,{p}d)
  {p}join:u64 = bit.or({p}a1,{p}a2)
  {p}prod:u64 = int.mul.wrap({p}join,{p}e)
  {p}shift:u64 = int.shr.checked({p}prod,{p}s)
  {out}:u64 = bit.and({p}shift,{byte_mask})
'''
        assert s.count(a)==1
        s=s.replace(a,text)
    s=s[:s.index('fn reverse8(')]
    return s
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');a=ap.parse_args()
    s=generate();p=R/'src/linux_packing_u64_byte_segments_mul_v2.hepta'
    if a.check:assert p.read_text()==s
    else:p.write_text(s)
    print(sha(s.encode()))
if __name__=='__main__':main()
