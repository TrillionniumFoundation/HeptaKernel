#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Specialize the CPL3 HIA scheduler for one of two AP-local LAPIC timers."""
import argparse
from hashlib import sha256
from pathlib import Path
import re
import sys

SOURCE = Path(__file__).resolve().parents[1]/'src/x86_smp_user_lapic_v1.inc.hepta'
BASE = 0x500000
STRIDE = 0x20000
READY = 'bd56f405df9a10be507cca155b0e06ffa6767ee0086d8b0c5c87978b92817eb4'
USER = 'c4d3476443636fabcb3958902fca7192f58328fe0176a917256ed2f3d990d5cc'


def compose(cpu, ready, user, timer, callback):
    if cpu not in (1, 2) or sha256(ready).hexdigest() != READY or sha256(user).hexdigest() != USER:
        raise ValueError('unexpected scheduler or AP')
    source = user.decode()
    arena = BASE+(cpu-1)*STRIDE

    def replace(before, after):
        nonlocal source
        if source.count(before) != 1:
            raise ValueError('source location '+before)
        source = source.replace(before, after)

    def block(begin, end, code):
        left = source.index(begin)
        right = source.index(end, left)
        replace(source[left:right], code)

    def constant(name, value):
        return f'  {name}:u64 = const() {{"value":{value}}}\n'

    # Relocate exactly the fixed scheduler, root and frame references.
    source = re.sub(r'("value":)([0-9]+)', lambda m: m[1]+str(
        int(m[2])-0x400000+arena if 0x400000 <= int(m[2]) < 0x420000 else int(m[2])), source)
    if not 0x100000 <= callback < 0x200000:
        raise ValueError('callback address')
    replace('  branch admit setup(', constant('destination_ap', callback)+constant('id_reg', 0xfee00020)+constant('want_id', cpu<<24)+
            '''  local_id:u32 = x86.mmio.read32(id_reg)
  observed_id:u64 = int.cast(local_id) {"mode":"wrap"}
  on_cpu:bool = compare.eq(observed_id,want_id)
  matched_callback:bool = compare.eq(callback,destination_ap)
  cpu_ok:bool = bool.and(on_cpu,matched_callback)
  accepted:bool = bool.and(cpu_ok,admit)
  branch accepted setup(''')
    replace('  first_task:u64 = ', constant('local_cpu', cpu)+constant('tag_a', cpu*256+1)+
            constant('tag_b', cpu*256+2)+'  first_task:u64 = ')
    replace('call(b,ready,z,one)', 'call(b,ready,local_cpu,one)')
    replace('"value":33620224', '"value":'+str((2 << 24) | ((cpu+1) << 16) | 256))
    replace('call(start_a,one)', 'call(start_a,tag_a)')
    replace('call(start_b,two)', 'call(start_b,tag_b)')
    block('  master:u16 = ', 'block refused()', constant('ap_number', cpu)+constant('arm', 1)+
          '''  _ = x86.msr.write(user_index,cz)
  _ = x86.msr.write(index,dispatch)
  started:u64 = call(ap_number,arm) {"function":"f13"}
  active_timer:bool = compare.eq(started,arm)
  branch active_timer ready_user(firstptr) bad()
block ready_user(first_frame:u64)
  ret(first_frame)
''')
    block('  pic:u16 = ', '  zero:u64 = ', constant('local', cpu))
    block('  _ = x86.io.out8(pic,', '  prior:u64 = ', '')
    replace('  from_timer:bool = ', '  isr:u64 = call(local,prior) {"function":"f14"}\n  from_timer:bool = ')
    replace('  cpu0:u64 = const() {"value":65536}\n',
            constant('ap_owner', (cpu+1)<<16)+constant('ap_cpu', cpu))
    replace('call(basem,bytes,dz,dt)', 'call(basem,bytes,ap_cpu,dt)')
    replace('bit.or(id,cpu0)', 'bit.or(id,ap_owner)')
    block('  branch stop mask(ptr)', 'block fail()', constant('source_cpu', cpu)+
          constant('last_one', 1)+constant('normal_zero', 0)+
          '''  final_tick:u64 = select(stop,last_one,normal_zero)
  cleared:u64 = call(source_cpu,final_tick) {"function":"f15"}
  acknowledged:bool = compare.eq(cleared,last_one)
  branch acknowledged resume(ptr) fail()
block resume(incoming_frame:u64)
  ret(incoming_frame)
''')
    return ready.replace(b'f2,f3)', b'f2,f3,f9,f10)') + source.encode() + timer


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    parser.add_argument('--cpu', type=int, choices=(1, 2), required=True)
    parser.add_argument('--callback', type=lambda text: int(text, 0), required=True)
    args = parser.parse_args()
    sys.stdout.buffer.write(compose(args.cpu, (args.source_dir/'x86_ready_set_v1.hepta').read_bytes(),
                                    (args.source_dir/'x86_irq_preempt_user_v1.inc.hepta').read_bytes(),
                                    SOURCE.read_bytes(), args.callback))
