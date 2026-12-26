#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind deadline registration and reschedule publication to a single owner submission."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_irq as irq
import compose_x86_pool_ipi as ipi
import compose_x86_pool_mailbox as mailbox
import compose_x86_pool_lapic as lapic
import compose_x86_pool_lapic_wait as rearm
from compose_x86_pool_dispatch import symbols

SOURCE = lapic.SOURCE.parent/'x86_pool_submit_v1.inc.hepta'
SLOT = SOURCE.parent/'x86_pool_submit_slot_v1.inc.hepta'


def operations(owner, slot, requests, clock, *inputs):
    prior = rearm.operations(clock, *inputs)
    start = prior.index(b'fn f1(')
    stop = prior.index(b'fn f2(')
    if prior.count(b'\nfn ') != 40 or not owner.startswith(b'fn f1('):
        raise ValueError('owner and clock program structure')
    # Preserve the original deadline registration internally at f40.
    arm = prior[start:stop].replace(b'fn f1(', b'fn f40(', 1)
    return prior[:start]+owner+prior[stop:]+arm+slot+symbols(requests, (3, 4), 42)


def compose(*inputs):
    program = rearm.compose(*inputs)
    source = b'const() {"value":4197376}'
    if program.count(source) != 2:
        raise ValueError('expected two mailbox address sites')
    # Reserve the final 1024 bytes of the pool header, directly after the
    # 64 completion entries. Both callback phases need the same address.
    return program.replace(source, b'const() {"value":4684800}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=['operations', 'irq'], required=True)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    args = parser.parse_args()
    source = args.source_dir
    paths = [source/rearm.SOURCE.name, source/rearm.ENTRY.name, source/rearm.TIMER.name,
             source/lapic.SOURCE.name, source/lapic.ENTRY.name, source/mailbox.SOURCE.name,
             source/mailbox.BSP.name, source/mailbox.AP.name, source/ipi.SOURCE.name,
             source/ipi.SEND.name, source/irq.SOURCE.name, source/ipi.arbiter.SOURCE.name,
             source/'x86_counted_completion_v1.hepta', source/'x86_pool_deadline_v1.inc.hepta',
             source/'x86_pit_timeout_v1.inc.hepta', source/'x86_pool_wait_v1.inc.hepta',
             source/'x86_pool_dispatch_v1.inc.hepta']
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    if args.target == 'operations':
        selected = [source/SOURCE.name, source/SLOT.name, source/mailbox.SOURCE.name, paths[0]]
        sys.stdout.buffer.write(operations(*(p.read_bytes() for p in selected+paths[-10:])))
    else:
        sys.stdout.buffer.write(compose(*(p.read_bytes() for p in paths)))
