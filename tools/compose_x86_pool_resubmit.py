#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Allow multiple consecutive deadline waits under one active task lease."""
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

SOURCE = lapic.SOURCE.parent/'x86_pool_resubmit_v1.inc.hepta'
ACTIVE = SOURCE.parent/'x86_pool_active_lease_v1.inc.hepta'


def operations(owner, *inputs):
    return submit.operations(owner, *inputs)


def compose(active, *inputs):
    program = submit.compose(*inputs)
    if program.count(b'\nfn ') != 57 or not active.startswith(b'fn f57('):
        raise ValueError('unexpected callback helper inventory')
    program = rearm.splice(
        program, b'result:u64 = call(ab,an,ac,at,at,af) {"function":"f10"}',
        b'active_lease:u64 = call(ab,an,ac,at,af,signaled) {"function":"f57"}\n'
        b'  result:u64 = call(ab,an,ac,active_lease,at,af) {"function":"f10"}')
    program = rearm.splice(
        program, b'sp:u64 = call(sb,sn,sc,sk,future,sf) {"function":"f26"}',
        b'owner_role:u64 = const() {"value":0}\n'
        b'  lease_key:u64 = call(sb,sn,sc,sk,sf,owner_role) {"function":"f57"}\n'
        b'  sp:u64 = call(sb,sn,sc,lease_key,future,sf) {"function":"f26"}')
    return program+active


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
        selected = [source/SOURCE.name, source/submit.SLOT.name, source/mailbox.SOURCE.name, paths[0]]
        sys.stdout.buffer.write(operations(*(p.read_bytes() for p in selected+paths[-10:])))
    else:
        sys.stdout.buffer.write(compose((source/ACTIVE.name).read_bytes(), *(p.read_bytes() for p in paths)))
