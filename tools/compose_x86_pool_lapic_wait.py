#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose pair-local clocks, bounded timer rearming and the matching HIA deadline operations."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_irq as irq
import compose_x86_pool_ipi as ipi
import compose_x86_pool_mailbox as mailbox
import compose_x86_pool_lapic as lapic
from compose_x86_pool_dispatch import symbols

SOURCE = lapic.SOURCE.parent/'x86_pool_pair_clock_v1.inc.hepta'
ENTRY = SOURCE.parent/'x86_pool_lapic_wait_v1.inc.hepta'
TIMER = SOURCE.parent/'x86_pool_lapic_rearm_v1.inc.hepta'


def splice(body, old, new):
    if body.count(old) != 1:
        raise ValueError('unexpected clock read or callback')
    return body.replace(old, new)


def operations(clock, *inputs):
    program = ipi.arbiter.compose(*inputs)
    program = splice(program, b'start_tick:u64 = call(a,clock_off) {"function":"f14"}',
                     b'pair_addr:u64 = call(a,owner) {"function":"f39"}\n'
                     b'  nil_clock:u64 = const() {"value":0}\n'
                     b'  start_tick:u64 = x86.atomic.cmpxchg64(pair_addr,nil_clock,nil_clock)')
    program = splice(program, b'now:u64 = call(root,off) {"function":"f14"}',
                     b'pair_ptr:u64 = call(root,peer) {"function":"f39"}\n'
                     b'  now:u64 = x86.atomic.cmpxchg64(pair_ptr,empty,empty)')
    return program+symbols(clock, (0,), 39)


def compose(clock, entry, timer, *inputs):
    program = lapic.compose(*inputs)
    first, sep, second = entry.partition(b'block arbitrate(aa:')
    program = mailbox.replace_block(program, b'block clock(ga:', b'block task(a:', first)
    program = mailbox.replace_block(program, sep, b'block schedule(sa:', sep+second)
    program = splice(program, b'ticks:u64 = const() {"value":4681744}',
                     b'origin_cpu:u64 = const() {"value":4195840}\n'
                     b'  pair_pool:u64 = const() {"value":4681728}\n'
                     b'  shift_cpu:u64 = const() {"value":13}\n'
                     b'  offset_cpu:u64 = int.sub.wrap(region,origin_cpu)\n'
                     b'  event_cpu:u64 = int.shr.checked(offset_cpu,shift_cpu)\n'
                     b'  ticks:u64 = call(pair_pool,event_cpu) {"function":"f56"}')
    program = splice(program, b'now:u64 = call(root,off) {"function":"f16"}',
                     b'pair_ptr:u64 = call(root,peer) {"function":"f56"}\n'
                     b'  now:u64 = x86.atomic.cmpxchg64(pair_ptr,empty,empty)')
    start = program.index(b'fn f54(')
    if program.count(b'\nfn ') != 55 or not timer.startswith(b'fn f54('):
        raise ValueError('timer structure')
    return program[:start]+timer+symbols(clock, (0,), 56)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=['operations', 'irq'], required=True)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    args = parser.parse_args()
    source = args.source_dir
    paths = [source/SOURCE.name, source/ENTRY.name, source/TIMER.name,
             source/lapic.SOURCE.name, source/lapic.ENTRY.name, source/mailbox.SOURCE.name,
             source/mailbox.BSP.name, source/mailbox.AP.name, source/ipi.SOURCE.name,
             source/ipi.SEND.name, source/irq.SOURCE.name, source/ipi.arbiter.SOURCE.name,
             source/'x86_counted_completion_v1.hepta', source/'x86_pool_deadline_v1.inc.hepta',
             source/'x86_pit_timeout_v1.inc.hepta', source/'x86_pool_wait_v1.inc.hepta',
             source/'x86_pool_dispatch_v1.inc.hepta']
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    if args.target == 'operations':
        sys.stdout.buffer.write(operations(paths[0].read_bytes(), *(p.read_bytes() for p in paths[-10:])))
    else:
        sys.stdout.buffer.write(compose(*(p.read_bytes() for p in paths)))
