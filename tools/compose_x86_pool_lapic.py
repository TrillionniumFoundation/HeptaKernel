#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose per-CPU one-shot local APIC timers and two independent IPI paths."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_irq as irq
import compose_x86_pool_ipi as ipi
import compose_x86_pool_mailbox as mailbox
from compose_x86_pool_dispatch import HEADER, symbols

SOURCE = ipi.SOURCE.parent/'x86_pool_lapic_timer_v1.inc.hepta'
ENTRY = SOURCE.parent/'x86_pool_lapic_entry_v1.inc.hepta'


def compose(timers, entry, *inputs):
    _, ap = mailbox.compose(*inputs)
    # The delivery program is common to all CPUs. Use per-CPU status and GS
    # at +1536 so CPU 0 leaves the bootstrap and admission words undisturbed.
    patches = entry
    for start, stop, following in (
            (b'fn f6(', b'fn f7(', b'block enter(base:'),
            (b'block enter(base:', b'block enable(p:', b'block inspect(base:'),
            (b'block inspect(base:', b'block schedule(sa:', b'block complete(mp:'),
            (b'block complete(mp:', b'block acknowledge(addr:', b'block route(source:'),
            (b'block route(source:', b'block issue(dest:', b'')):
        cut = patches.index(following) if following else len(patches)
        ap = mailbox.replace_block(ap, start, stop, patches[:cut])
        patches = patches[cut:]
    for old, new in (
            (b'table:u64 = const() {"value":2048}', b'table:u64 = const() {"value":512}'),
            (b'origin:u64 = const() {"value":4096}', b'origin:u64 = const() {"value":2560}')):
        if ap.count(old) != 1:
            raise ValueError('local APIC layout or tick site')
        ap = ap.replace(old, new)
    # Insert the CPU 0 callback after the three AP entries.
    return (HEADER + b'exports(f0,f1,f2,f3,f4,f5)\n'
            + symbols(ap+timers, (*range(5), 54, *range(5, 54)), 0))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    args = parser.parse_args()
    source = args.source_dir
    paths = [source/SOURCE.name, source/ENTRY.name, source/mailbox.SOURCE.name,
             source/mailbox.BSP.name, source/mailbox.AP.name, source/ipi.SOURCE.name,
             source/ipi.SEND.name, source/irq.SOURCE.name, source/ipi.arbiter.SOURCE.name,
             source/'x86_counted_completion_v1.hepta', source/'x86_pool_deadline_v1.inc.hepta',
             source/'x86_pit_timeout_v1.inc.hepta', source/'x86_pool_wait_v1.inc.hepta',
             source/'x86_pool_dispatch_v1.inc.hepta']
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    sys.stdout.buffer.write(compose(*(p.read_bytes() for p in paths)))
