#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deliver a first- or second-wait completion from AP 3's first local timer interrupt."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_pool_irq as irq
import compose_x86_pool_ipi as ipi
import compose_x86_pool_mailbox as mailbox
import compose_x86_pool_lapic as lapic
import compose_x86_pool_lapic_wait as rearm
import compose_x86_pool_resubmit as repeat
from compose_x86_pool_dispatch import symbols

SOURCE = lapic.SOURCE.parent/'x86_pool_irq_complete_v1.inc.hepta'


def compose(fragment, active, *inputs):
    program = repeat.compose(active, *inputs)
    arbiter = ipi.arbiter.compose(*inputs[-10:])
    # Alternate initial counts by lease so both modes include
    # staggered orderings as well as equal-count timers.
    program = rearm.splice(program, b'bit:u64 = bit.and(r,one)',
                           b'lifetime:u64 = int.shr.checked(r,one)\n'
                           b'  bit:u64 = bit.and(lifetime,one)')
    program = rearm.splice(program, b'group:u64 = bit.and(r,pair)',
                           b'group:u64 = bit.and(lifetime,pair)')
    program = rearm.splice(
        program, b'  result:u64 = call(ab,an,ac,active_lease,at,af) {"function":"f10"}',
        b'  delivered_word:u64 = call(ab,an,ac,ar,at,af) {"function":"f58"}\n'
        b'  signaled_ok:bool = compare.eq(delivered_word,signaled)\n'
        b'  result:u64 = call(ab,an,ac,active_lease,at,af) {"function":"f59"}')
    program = rearm.splice(
        program, b'  event_ok:bool = compare.eq(recorded,signaled)',
        b'  record_ok:bool = compare.eq(recorded,signaled)\n'
        b'  event_ok:bool = bool.and(record_ok,signaled_ok)')
    return program+fragment+symbols(arbiter, (3, 11, 13, 14, 17, 31, *range(32, 38)), 60)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir', type=Path, default=SOURCE.parent)
    args = parser.parse_args()
    source = args.source_dir
    paths = [source/SOURCE.name, source/repeat.ACTIVE.name, source/rearm.SOURCE.name,
             source/rearm.ENTRY.name, source/rearm.TIMER.name,
             source/lapic.SOURCE.name, source/lapic.ENTRY.name, source/mailbox.SOURCE.name,
             source/mailbox.BSP.name, source/mailbox.AP.name, source/ipi.SOURCE.name,
             source/ipi.SEND.name, source/irq.SOURCE.name, source/ipi.arbiter.SOURCE.name,
             source/'x86_counted_completion_v1.hepta', source/'x86_pool_deadline_v1.inc.hepta',
             source/'x86_pit_timeout_v1.inc.hepta', source/'x86_pool_wait_v1.inc.hepta',
             source/'x86_pool_dispatch_v1.inc.hepta']
    paths += [source/f'x86_{name}_v1.hepta' for name in
              ('stack_pool', 'ready_set', 'task_stack_selector', 'task_stack_update')]
    sys.stdout.buffer.write(compose(*(p.read_bytes() for p in paths)))
