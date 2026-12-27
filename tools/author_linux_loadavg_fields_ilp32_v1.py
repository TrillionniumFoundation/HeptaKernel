#!/usr/bin/env python3
"""Specialize exact Linux loadavg fields HIA peer for 32-bit unsigned long."""
import argparse,hashlib
from pathlib import Path
PIN='bbac9fdb7951aeced2fbfa49d63f705910737e456cef9f84f07cf161bcc4ec02'
def author(peer):
    assert hashlib.sha256(peer).hexdigest()==PIN
    s=peer.decode()
    for a,b in (
        ('native_linux_sched_loadavg_fields_lp64_v1','native_linux_loadavg_fields_ilp32_values_v1'),
        ('si:usize = const() {"value":24}','si:usize = const() {"value":12}'),
        ('so:usize = const() {"value":48}','so:usize = const() {"value":24}'),
        ('p8:u64 = const() {"value":8}','p8:u64 = const() {"value":4}'),
        ('p16:u64 = const() {"value":16}','p16:u64 = const() {"value":8}'),
        ('p24:u64 = const() {"value":24}','p24:u64 = const() {"value":12}'),
        ('p32:u64 = const() {"value":32}','p32:u64 = const() {"value":16}'),
        ('p40:u64 = const() {"value":40}','p40:u64 = const() {"value":20}'),
        ('width:u64 = const() {"value":8}','width:u64 = const() {"value":4}')):
        assert s.count(a)==(2 if a.startswith('native_linux') or a.startswith('width:') else 1)
        s=s.replace(a,b)
    s=s.replace('  ar:u64 = int.add.wrap(a,rounding)','  wrapmask:u64 = const() {"value":4294967295}\n  awide:u64 = int.add.wrap(a,rounding)\n  ar:u64 = bit.and(awide,wrapmask)')
    for name in ('b','c'):
        s=s.replace(f'  {name}r:u64 = int.add.wrap({name},rounding)',f'  {name}wide:u64 = int.add.wrap({name},rounding)\n  {name}r:u64 = bit.and({name}wide,wrapmask)')
    return s
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('peer',type=Path);args=p.parse_args();print(author(args.peer.read_bytes()),end='')
