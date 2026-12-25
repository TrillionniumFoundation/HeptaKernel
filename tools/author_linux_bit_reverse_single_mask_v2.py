#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Single-mask bit permutations for four original anonymous numeric exports."""
import argparse,hashlib,re
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(x):return hashlib.sha256(x).hexdigest()
def generate():
    s=(R/'src/linux_bit_reverse_values_v1.hepta').read_text()
    assert sha(s.encode())=='cc9efecb64597b84284d5cbae7c1a427b0390b6937dbe49533f54f1e3c97d71d'
    count=0
    def repl(m):
        nonlocal count
        i,lo,hi,k,cur=m.groups();assert int(hi)==int(lo)<<int(k);count+=1
        return f'''  lo{i}:u64 = const() {{"value":{lo}}}
  sh{i}:u64 = const() {{"value":{k}}}
  left{i}:u64 = bit.and({cur},lo{i})
  right{i}:u64 = int.shr.checked({cur},sh{i})
  l{i}:u64 = int.shl.checked(left{i},sh{i})
  r{i}:u64 = bit.and(right{i},lo{i})
'''
    regex=r'  lo(\d+):u64 = const\(\) \{"value":(\d+)\}\n  hi\1:u64 = const\(\) \{"value":(\d+)\}\n  sh\1:u64 = const\(\) \{"value":(\d+)\}\n  left\1:u64 = bit.and\((\w+),lo\1\)\n  right\1:u64 = bit.and\(\5,hi\1\)\n  l\1:u64 = int.shl.checked\(left\1,sh\1\)\n  r\1:u64 = int.shr.checked\(right\1,sh\1\)\n'
    s=re.sub(regex,repl,s);assert count==15
    return s
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_bit_reverse_single_mask_v2.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(sha(s.encode()))
if __name__=='__main__':main()
