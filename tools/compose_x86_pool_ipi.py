#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose the IRQ0 sender and per-CPU xAPIC delivery with the shared HIA pool."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_irq as irq
import compose_x86_pool_completion as arbiter
import compose_x86_pool_dispatch as dispatch
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = arbiter.SOURCE.parent/'x86_pool_ipi_v1.inc.hepta'
SEND = SOURCE.parent/'x86_pool_ipi_bsp_v1.inc.hepta'


def compose(fragment, send, clock, *inputs):
    # Deliver only after publication, PIC masking and EOI. Preserve all other
    # paths of the BSP interrupt implementation, including its refusal path.
    bsp = irq.compose(clock, *inputs)
    point = b'  branch published done(pointer) fail()\nblock done(value:u64)'
    if bsp.count(point) != 1:
        raise ValueError('BSP IRQ publication site')
    bsp = bsp.replace(point, b'  branch published send(pointer) fail()\n' + send
                      + b'block done(value:u64)') + symbols(fragment, (5,), 41)
    # f9 is the completion resolver, f15 the aligned word read, and f25 the
    # ready-claim + stack selector. Import their direct-call closures only.
    ap = HEADER + b'exports(f0,f1,f2,f3,f4)\n' + fragment
    ap += symbols(arbiter.compose(*inputs), (2, 4, 8, 11, 12, 13, 14, 17, 19, *range(32, 39)), 9)
    ap += symbols(dispatch.compose(*inputs[-5:]), (0, 3, 4, 6, 7, 8, 9, 11, 13, 15, 16, 17,
                                                   20, 22, 23, *range(25, 33)), 25)
    return bsp, ap


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    parser.add_argument('--target', choices=['bsp', 'ap'], required=True)
    args = parser.parse_args()
    source = args.source_dir
    paths = [source/SOURCE.name, source/SEND.name, source/irq.SOURCE.name, source/arbiter.SOURCE.name,
             source/'x86_counted_completion_v1.hepta', source/'x86_pool_deadline_v1.inc.hepta',
             source/'x86_pit_timeout_v1.inc.hepta', source/'x86_pool_wait_v1.inc.hepta',
             source/'x86_pool_dispatch_v1.inc.hepta']
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    sys.stdout.buffer.write(compose(*(p.read_bytes() for p in paths))[int(args.target == 'ap')])
