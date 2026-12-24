#!/usr/bin/env python3
"""Width-specific specialization of the exact LP64 copied mathematics."""
import argparse,hashlib
from pathlib import Path
PIN='b3ea58d5ce9b148360a3a0900cd94c24e30cf54a14bde868716496039c0b1912'
def author(peer):
    assert hashlib.sha256(peer).hexdigest()==PIN
    s=peer.decode()
    for a,b in (
      ('native_linux_sched_loadavg_values_lp64_v1','native_linux_loadavg_math_ilp32_values_v1'),
      ('si:usize = const() {"value":40}','si:usize = const() {"value":20}'),
      ('so:usize = const() {"value":48}','so:usize = const() {"value":24}'),
      ('p8:u64 = const() {"value":8}','p8:u64 = const() {"value":4}'),
      ('p16:u64 = const() {"value":16}','p16:u64 = const() {"value":8}'),
      ('p24:u64 = const() {"value":24}','p24:u64 = const() {"value":12}'),
      ('p32:u64 = const() {"value":32}','p32:u64 = const() {"value":16}'),
      ('q8:u64 = const() {"value":8}','q8:u64 = const() {"value":4}'),
      ('q16:u64 = const() {"value":16}','q16:u64 = const() {"value":8}'),
      ('q24:u64 = const() {"value":24}','q24:u64 = const() {"value":12}'),
      ('q32:u64 = const() {"value":32}','q32:u64 = const() {"value":16}'),
      ('q40:u64 = const() {"value":40}','q40:u64 = const() {"value":20}'),
      ('maxfrac:u64 = const() {"value":63}','maxfrac:u64 = const() {"value":31}'),
      ('width:u64 = const() {"value":8}','width:u64 = const() {"value":4}')):
        assert s.count(a)==(2 if a.startswith('native_linux') or a.startswith('width:') else 1)
        s=s.replace(a,b)
    repl={
      '  diff:u64 = int.sub.wrap(fixed,exp)':'  mask:u64 = const() {"value":4294967295}\n  diff_wide:u64 = int.sub.wrap(fixed,exp)\n  diff:u64 = bit.and(diff_wide,mask)',
      '  newload:u64 = int.add.wrap(left,right)':'  newload_wide:u64 = int.add.wrap(left,right)\n  newload:u64 = bit.and(newload_wide,mask)',
      '  rounded:u64 = int.add.wrap(cv,almost)':'  mask_ceil:u64 = const() {"value":4294967295}\n  rounded_wide:u64 = int.add.wrap(cv,almost)\n  rounded:u64 = bit.and(rounded_wide,mask_ceil)',
      '  rounded:u64 = int.add.wrap(prod,half)':'  mask_prod:u64 = const() {"value":4294967295}\n  rounded_wide:u64 = int.add.wrap(prod,half)\n  rounded:u64 = bit.and(rounded_wide,mask_prod)'}
    for a,b in repl.items():
      assert s.count(a)==1;s=s.replace(a,b)
    return s
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('peer',type=Path);a=p.parse_args();print(author(a.peer.read_bytes()),end='')
