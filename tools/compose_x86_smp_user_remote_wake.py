#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replace the local A timer wake by reciprocal AP ready-table wakes."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_x86_smp_user_blocked as blocked

SOURCE = blocked.SOURCE.with_name('x86_smp_user_remote_wake_v1.inc.hepta')


def compose(cpu, ready, user, timer, timed, paired, accounting, wait, remote, callback):
    data = blocked.compose(cpu, ready, user, timer, timed, paired, accounting, wait, callback)
    other = 3-cpu
    target = 0x500000+(other-1)*0x20000
    receipt = 0x55a000+(other-1)*2048+1720
    marker = b'  woke:u64 = call(ptr,total,slot,slot) {"function":"f1"}\n'
    if data.count(marker) != 1:
        raise ValueError('ready table wake boundary')
    transfer = f'''  other_queue:u64 = const() {{"value":{target}}}
  other_trace:u64 = const() {{"value":{receipt}}}
  wrong_queue:u64 = call(trace,ptr,total,slot,ptr,other_trace) {{"function":"f20"}}
  wrong_trace:u64 = call(trace,ptr,total,slot,other_queue,trace) {{"function":"f20"}}
  rejected_pair:u64 = bit.or(wrong_queue,wrong_trace)
  exact_pair:bool = compare.eq(rejected_pair,reset)
  signalled:u64 = call(trace,ptr,total,slot,other_queue,other_trace) {{"function":"f20"}}
  woke:u64 = select(exact_pair,signalled,reset)
'''
    return data.replace(marker, transfer.encode())+remote
