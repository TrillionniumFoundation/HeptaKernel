#!/usr/bin/env python3
"""ILP32 specialization of exact peer LP64 copied-value source.
Only the public word width/offsets and shift admission change.
"""
from pathlib import Path
import argparse,hashlib
PIN='1ce95bb794c7f7637d23560cb20f35e3fd2e3cea82e6794a7f40322863940d64'
def author(peer):
    assert hashlib.sha256(peer).hexdigest()==PIN
    s=peer.decode()
    replacements={
      'native_linux_sched_avenrun_values_lp64_v1':'native_linux_sysinfo_avenrun_ilp32_values_v1',
      'si:usize = const() {"value":40}':'si:usize = const() {"value":20}',
      'so:usize = const() {"value":24}':'so:usize = const() {"value":12}',
      'p24:u64 = const() {"value":24}':'p24:u64 = const() {"value":12}',
      'p32:u64 = const() {"value":32}':'p32:u64 = const() {"value":16}',
      'bound:u64 = const() {"value":63}':'bound:u64 = const() {"value":31}',
      'q8:u64 = const() {"value":8}':'q8:u64 = const() {"value":4}',
      'q16:u64 = const() {"value":16}':'q16:u64 = const() {"value":8}',
      'width:u64 = const() {"value":8}':'width:u64 = const() {"value":4}'}
    for a,b in replacements.items():
        assert s.count(a)==(2 if a.startswith('width:') or a.startswith('native_linux') else 1),a
        s=s.replace(a,b)
    # Original unsigned long adds modulo 32 before shifting. The output store
    # preserves only the low 32 bits, independently of machine register width.
    for k in ('a','b','c'):
        old=f'  {k}r:u64 = int.shl.checked({k}add,shiftv)'
        s=s.replace(old,f'  {k}wrap:u64 = bit.and({k}add,mask)\n  {k}r:u64 = int.shl.checked({k}wrap,shiftv)')
    s=s.replace('  aadd:u64', '  mask:u64 = const() {"value":4294967295}\n  aadd:u64')
    return s

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('peer',type=Path);args=p.parse_args()
    print(author(args.peer.read_bytes()),end='')
