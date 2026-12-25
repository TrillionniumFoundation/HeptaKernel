#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Three existing anonymous numerical highest-bit exports, fixed select stages."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def generate():
    s=(R/'src/linux_bit_scan_v1.hepta').read_text();assert sha(s.encode())=='e55ab86134ef2a4920b8971d710e1e95e281ee3534526acc897f310d4f0cf844'
    for name,start,shifts in [('native_linux_fls32_v1',1,(16,8,4,2,1)),('native_linux_fls64_v1',1,(32,16,8,4,2,1)),('native_linux_fls64_nonzero_v1',0,(32,16,8,4,2,1))]:
        i=s.index('fn '+name+'(');j=s.index('block init(',i);e=s.index('end\n',j)
        body=f'''block init(initial_word:u64)
  initial_index:u64 = const() {{"value":{start}}}
  z0:u64 = const() {{"value":0}}
'''
        idx='initial_index';word='initial_word'
        for n,k in enumerate(shifts):
            body+=f'''  delta_const{n}:u64 = const() {{"value":{k}}}
  up{n}:u64 = int.shr.checked({word},delta_const{n})
  take{n}:bool = compare.ne(up{n},z0)
  w{n}:u64 = select(take{n},up{n},{word})
  delta{n}:u64 = select(take{n},delta_const{n},z0)
  ix{n}:u64 = int.add.wrap({idx},delta{n})
'''
            idx=f'ix{n}';word=f'w{n}'
        body+=f'  ret({idx})\n';s=s[:j]+body+s[e:]
    return s
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_fls_fixed_stages_v2.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(sha(s.encode()))
if __name__=='__main__':main()
