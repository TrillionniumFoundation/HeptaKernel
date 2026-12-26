#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recover the exact live lease for a pending post-interrupt stack delivery."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_return_claim as claim
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = claim.SOURCE.parent/'x86_pool_return_owner_v1.inc.hepta'
IDLE = SOURCE.parent/'x86_pool_bounded_idle_v1.inc.hepta'
REPORT = SOURCE.parent/'x86_pool_first_failure_v1.hepta'
REFERENCE = '0ff3388cb8a342efdf967fa42e3a3dd48e2276c4cc5cf5ded4a8458f9f9609ba'


def interrupts(irq, idle):
    if sha256(irq).hexdigest() != REFERENCE:
        raise ValueError('unexpected interrupt program')
    start, stop = irq.index(b'fn f1('), irq.index(b'fn f2(')
    body = claim.queue.mailbox.replace_block(irq[start:stop], b'block enable(p:', b'block done(value:', idle)
    return irq[:start]+body+irq[stop:]


def controller(helper, irq):
    if sha256(irq).hexdigest() != REFERENCE or not helper.startswith(b'fn f67('):
        raise ValueError('unexpected return claim program')
    functions = (62, 64, 67, 65, 66, *range(13, 18), *range(27, 38), *range(41, 53), 57)
    return HEADER+b'exports(f0,f1,f2)\n'+symbols(irq+helper, functions, 0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    parser.add_argument('--target', choices=['controller', 'irq'], default='controller')
    args = parser.parse_args()
    source = args.source_dir
    inputs = claim.paths(source)+[source/claim.queue.ipi.arbiter.SOURCE.name,
                                  source/'x86_counted_completion_v1.hepta',
                                  source/'x86_pool_deadline_v1.inc.hepta',
                                  source/'x86_pit_timeout_v1.inc.hepta',
                                  source/'x86_pool_wait_v1.inc.hepta',
                                  source/'x86_pool_dispatch_v1.inc.hepta']
    inputs += [source/f'x86_{name}_v1.hepta' for name in
               ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    irq = claim.compose(*(path.read_bytes() for path in inputs))
    if args.target == 'irq':
        sys.stdout.buffer.write(interrupts(irq, (source/IDLE.name).read_bytes()))
    else:
        sys.stdout.buffer.write(controller((source/SOURCE.name).read_bytes(), irq))
