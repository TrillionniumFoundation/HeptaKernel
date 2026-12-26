#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Require a verified earliest future waiter before rearming an idle pair timer."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_wait_queue as queue
from compose_x86_pool_mailbox import replace_block

import compose_x86_pool_dual_queue as dual
from compose_x86_pool_lapic_wait import splice
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = dual.SOURCE.parent/'x86_pool_next_deadline_v1.inc.hepta'
ENTRY = SOURCE.parent/'x86_pool_queue_rearm_v1.inc.hepta'
REFERENCE = '96edee8849b5c7cb8f5a205d9f09ee3c1cfaffc28896a3ade11c63429109eeba'


def compose(helper, entry, *inputs):
    original = dual.compose(*inputs)
    if sha256(original).hexdigest() != REFERENCE:
        raise ValueError('dual queue input drift')
    program = replace_block(original, b'block scan(aa:', b'block selected(da:', entry)
    # The previous profile never presented an empty first scan. Its
    # dormant retry check inherited the two-slot limit from single waits.
    program = splice(program, b'branch complete finish(c,f,out,t,ptr,prior) pending(c,f,k,out,t,shots,second,max,z)',
                     b'four_slots:u64 = const() {"value":4}\n'
                     b'  branch complete finish(c,f,out,t,ptr,prior) pending(c,f,k,out,t,shots,four_slots,max,z)')
    program = splice(program, b'branch allowed record(pc,pf,blank,clock) fail()',
                     b'early_flag:u64 = const() {"value":8}\n'
                     b'  early_ticket:u64 = bit.or(token,early_flag)\n'
                     b'  branch allowed record(pc,pf,early_ticket,clock) fail()')
    if not helper.startswith(b'fn f60(') or helper.count(b'\nfn ') != 1:
        raise ValueError('unexpected future wait helper')
    return program+helper


def next_deadline(program):
    return HEADER+b'exports(f0)\n'+symbols(program, (60, 61, *range(13, 19), 56, 57), 0)


def paths(source):
    return [source/SOURCE.name, source/ENTRY.name, source/dual.SOURCE.name,
            source/queue.SOURCE.name, source/queue.ENTRY.name, *queue.callbacks(source)]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    parser.add_argument('--target', choices=['irq', 'next'], default='irq')
    args = parser.parse_args()
    source = args.source_dir
    inputs = paths(source)+[source/queue.ipi.arbiter.SOURCE.name,
                            source/'x86_counted_completion_v1.hepta',
                            source/'x86_pool_deadline_v1.inc.hepta', source/'x86_pit_timeout_v1.inc.hepta',
                            source/'x86_pool_wait_v1.inc.hepta', source/'x86_pool_dispatch_v1.inc.hepta']
    inputs += [source/f'x86_{name}_v1.hepta' for name in
               ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    program = compose(*(p.read_bytes() for p in inputs))
    sys.stdout.buffer.write(next_deadline(program) if args.target == 'next' else program)
