#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Use a local nice-10 service threshold to activate the AP3 worker."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_smp_idle_drain as drain

SOURCE = Path(__file__).resolve().parents[1]/'src/x86_smp_idle_service_v1.inc.hepta'


def compose(cpu, ready, user, timer, timed, wait, ipi, dispatch, callback, pending, service):
    program = drain.compose(cpu, ready, user, timer, timed, wait, ipi, dispatch, callback, pending)
    # Keep the ordinary local wake in f19. Its seventh tick no longer
    # publishes the remote worker or sends an IPI.
    signal = program.index(b'block signal(', program.index(b'fn f19('))
    first = program.index(b'  worker:u64 = const()', signal)
    end = program.index(b'  duplicate:u64 = call(ptr,total,slot,slot)', first)
    original = wait[wait.index(b'  woke:u64 = call(ptr,total,slot,slot)'):].splitlines()[0]
    replaced = program[first:end]
    if replaced.count(b'{"function":"f20"}') != 3:
        raise ValueError('notification path')
    program = program[:first]+original+b'\n'+program[end:]
    program = drain.once(program, b'  safe_wait:bool = compare.eq(waiting,wi)\n',
                         b'''  routed:u64 = call(accounting,processor,owner_ticket,waiting) {"function":"f26"}
  safe_wait:bool = compare.eq(routed,wi)
''')
    return program+service
