#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply the AP's timed eligibility to actual HIA readiness transitions."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_smp_user_service as service

SOURCE = service.SOURCE.with_name('x86_smp_user_blocked_v1.inc.hepta')


def compose(cpu, ready, user, timer, timed, paired, accounting, blocked, callback):
    source = service.compose(cpu, ready, user, timer, timed, paired, accounting, callback)
    arena = service.peer.policy.lapic.BASE+(cpu-1)*service.peer.policy.lapic.STRIDE
    start = b'  change:bool = compare.eq(action,wi)\n'
    end = b'continue_task(wf,action,wi,wz)'
    if source.count(start) != 1 or source.count(end) != 1:
        raise ValueError('timed selection boundary')
    apply = f'''  wait_queue:u64 = const() {{"value":{arena}}}
  wait_ap:u64 = const() {{"value":{cpu}}}
  updated_wait:u64 = call(accounting,wait_queue,owner_ticket,wait_ap,action) {{"function":"f19"}}
  checked_wait:bool = compare.eq(updated_wait,wi)
  selected_wait:u64 = select(checked_wait,action,wz)
  change:bool = compare.eq(selected_wait,wi)
'''
    # f3 prepares the live word, but commit consumes the original
    # unmarked owner ticket. Only the first dispatch has this mark.
    ticket = b'  ticket:u64 = x86.atomic.cmpxchg64(dc,dz,dz)\n'
    if source.count(ticket) != 1:
        raise ValueError('ready ticket boundary')
    source = source.replace(ticket, b'''  marked_owner:u64 = x86.atomic.cmpxchg64(dc,dz,dz)
  owner_bits:u64 = const() {"value":18446744073709551614}
  prepared_owner:u64 = bit.and(marked_owner,owner_bits)
  first_sleep:bool = compare.eq(dn,dz)
  ticket:u64 = select(first_sleep,prepared_owner,marked_owner)
''')
    return source.replace(start, apply.encode()).replace(
        end, b'continue_task(wf,selected_wait,wi,wz)')+blocked
