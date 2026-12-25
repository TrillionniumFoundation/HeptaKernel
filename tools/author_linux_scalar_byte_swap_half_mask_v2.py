#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous numeric byte permutations with one general mask and full-half special case."""
import argparse,hashlib,re
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def generate():
    s=(R/'src/linux_scalar_byte_swap_values_v1.hepta').read_text();assert sha(s.encode())=='094717a205171bb28def01aeefe402616a781fe4dd00b96e69c2eea5b8624779'
    pieces=s.split('fn ');out=[pieces[0]];total=halves=0
    pattern=r'  lo(\d+):u64 = const\(\) \{"value":(\d+)\}\n  hi\1:u64 = const\(\) \{"value":(\d+)\}\n  sh\1:u64 = const\(\) \{"value":(\d+)\}\n  low\1:u64 = bit.and\((\w+),lo\1\)\n  high\1:u64 = bit.and\(\5,hi\1\)\n  left\1:u64 = int.shl.checked\(low\1,sh\1\)\n  right\1:u64 = int.shr.checked\(high\1,sh\1\)\n'
    for body in pieces[1:]:
        width=int(re.search(r'mask:u64 = const\(\) \{"value":(\d+)\}',body)[1]).bit_length()
        def change(m):
            nonlocal total,halves
            i,lo,hi,k,cur=m.groups();assert int(hi)==int(lo)<<int(k);total+=1
            v=f'''  lo{i}:u64 = const() {{"value":{lo}}}
  sh{i}:u64 = const() {{"value":{k}}}
  low{i}:u64 = bit.and({cur},lo{i})
  left{i}:u64 = int.shl.checked(low{i},sh{i})
'''
            if 2*int(k)==width:
                assert int(lo)==(1<<int(k))-1;halves+=1
                return v+f'  right{i}:u64 = int.shr.checked({cur},sh{i})\n'
            return v+f'  high{i}:u64 = int.shr.checked({cur},sh{i})\n  right{i}:u64 = bit.and(high{i},lo{i})\n'
        out.append('fn '+re.sub(pattern,change,body))
    assert total==8 and halves==4
    return ''.join(out)
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_scalar_byte_swap_half_mask_v2.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(sha(s.encode()))
if __name__=='__main__':main()
