#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resolve one eligible suspended task per interrupt in cyclic slot order."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_irq as irq
import compose_x86_pool_ipi as ipi
import compose_x86_pool_mailbox as mailbox
import compose_x86_pool_lapic as lapic
import compose_x86_pool_lapic_wait as rearm
import compose_x86_pool_submit as submit

import compose_x86_pool_resubmit as repeat
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = repeat.SOURCE.parent/'x86_pool_wait_queue_v1.inc.hepta'
ENQUEUE = SOURCE.parent/'x86_pool_enqueue_v1.inc.hepta'
ENTRY = SOURCE.parent/'x86_pool_queue_irq_v1.inc.hepta'


def operations(enqueue, *inputs):
    original = repeat.operations(*inputs)
    start, stop = original.index(b'fn f1('), original.index(b'fn f2(')
    submitter = mailbox.replace_block(original[start:stop], b'block commit(location:',
                                       b'block done(value:', enqueue)
    return original[:start]+submitter+original[stop:]


def compose(queue, entry, *inputs):
    original = repeat.compose(*inputs)
    if original.count(b'\nfn ') != 58 or not queue.startswith(b'fn f58(') or queue.count(b'\nfn ') != 1:
        raise ValueError('unexpected wait queue inventory')
    start, stop = original.index(b'fn f8('), original.index(b'fn f9(')
    first, second = entry.split(b'block complete(')
    callback = mailbox.replace_block(original[start:stop], b'block task(a:', b'block retry(local_', first)
    callback = mailbox.replace_block(callback, b'block complete(mp:', b'block acknowledge(addr:',
                                     b'block complete('+second)
    return original[:start]+callback+original[stop:]+queue


def scanner(program):
    # Pure subset of the guest callback. Exclude all device and privileged operations.
    return HEADER+b'exports(f0)\n'+symbols(program, (58, 59, *range(10, 26), 56, 57), 0)


def callbacks(source):
    return [source/repeat.ACTIVE.name, source/rearm.SOURCE.name, source/rearm.ENTRY.name,
            source/rearm.TIMER.name, source/lapic.SOURCE.name, source/lapic.ENTRY.name,
            source/mailbox.SOURCE.name, source/mailbox.BSP.name, source/mailbox.AP.name,
            source/ipi.SOURCE.name, source/ipi.SEND.name, source/irq.SOURCE.name]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=['operations', 'scan', 'irq'], required=True)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    args = parser.parse_args()
    source = args.source_dir
    paths = [source/ipi.arbiter.SOURCE.name, source/'x86_counted_completion_v1.hepta',
             source/'x86_pool_deadline_v1.inc.hepta', source/'x86_pit_timeout_v1.inc.hepta',
             source/'x86_pool_wait_v1.inc.hepta', source/'x86_pool_dispatch_v1.inc.hepta']
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    if args.target == 'operations':
        selected = [source/ENQUEUE.name, source/repeat.SOURCE.name, source/submit.SLOT.name,
                    source/mailbox.SOURCE.name, source/rearm.SOURCE.name]
        program = operations(*(p.read_bytes() for p in selected+paths))
    else:
        selected = [source/SOURCE.name, source/ENTRY.name, *callbacks(source)]
        program = compose(*(p.read_bytes() for p in selected+paths))
        if args.target == 'scan':
            program = scanner(program)
    sys.stdout.buffer.write(program)
