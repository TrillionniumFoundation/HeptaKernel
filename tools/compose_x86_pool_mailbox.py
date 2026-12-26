#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Use posted, generation-checked tickets in the BSP and AP interrupt paths."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_irq as irq
import compose_x86_pool_ipi as ipi
from compose_x86_pool_dispatch import symbols

SOURCE = ipi.SOURCE.parent/'x86_reschedule_mailbox_v1.hepta'
BSP = SOURCE.parent/'x86_pool_mailbox_bsp_v1.inc.hepta'
AP = SOURCE.parent/'x86_pool_mailbox_ap_v1.inc.hepta'


def replace_block(program, first, stop, replacement):
    if program.count(first) != 1 or program.count(stop) != 1 or not replacement.startswith(first):
        raise ValueError('unexpected interrupt block')
    start = program.index(first)
    end = program.index(stop, start)
    return program[:start]+replacement+program[end:]


def compose(mailbox, bsp_patch, ap_patch, *inputs):
    bsp, ap = ipi.compose(*inputs)
    # Only the callbacks consume requests. Keep posting in the owner path.
    bsp = replace_block(bsp, b'block arbitrate(address:', b'block record(fp:', bsp_patch)
    bsp += symbols(mailbox, range(1, 5), 42)
    task, sep, log = ap_patch.partition(b'block record(p:')
    ap = replace_block(ap, b'block task(a:', b'block arbitrate(aa:', task)
    ap = replace_block(ap, b'block record(p:', b'block acknowledge(addr:', sep+log)
    ap += symbols(mailbox, range(1, 5), 48)
    return bsp, ap


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    parser.add_argument('--target', choices=['bsp', 'ap'], required=True)
    args = parser.parse_args()
    source = args.source_dir
    paths = [source/SOURCE.name, source/BSP.name, source/AP.name, source/ipi.SOURCE.name,
             source/ipi.SEND.name, source/irq.SOURCE.name, source/ipi.arbiter.SOURCE.name,
             source/'x86_counted_completion_v1.hepta', source/'x86_pool_deadline_v1.inc.hepta',
             source/'x86_pit_timeout_v1.inc.hepta', source/'x86_pool_wait_v1.inc.hepta',
             source/'x86_pool_dispatch_v1.inc.hepta']
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    sys.stdout.buffer.write(compose(*(p.read_bytes() for p in paths))[int(args.target == 'ap')])
