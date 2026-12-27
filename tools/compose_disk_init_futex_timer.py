#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Wire a typed timespec into the private waiter and the existing PIT callback."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compose_disk_init_timed_pair import once

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program, adapter):
    program = once(program, b'exports(f0,f40)\n', b'exports(f0,f44)\n')
    program = once(program, b'call(raw_frame,a_state,a_ticks) {"function":"f32"}',
                   b'call(raw_frame,a_state,a_ticks) {"function":"f46"}')
    program = once(program, b'  timeout_ok:bool = compare.eq(timeout,timeout_expected)',
                   b'''  timed_address:u64 = const() {"value":6291464}
  finite:bool = compare.eq(timeout,timed_address)
  indefinite:bool = compare.eq(timeout,timeout_expected)
  timeout_ok:bool = bool.or(finite,indefinite)''')
    program = once(program, b'''  poll_expected:u64 = const() {"value":0}
  poll_ok:bool = compare.eq(poll,poll_expected)''',
                   b'  poll_ok:bool = call(queue,poll) {"function":"f47"}')
    program = once(program, b'call(base,step) {"function":"f39"}',
                   b'call(base,step) {"function":"f48"}')
    program += (SRC/'disk_init_futex_timer_v1.inc.hepta').read_bytes()
    adapter = once(adapter, b'  jump request(fp,data,ctx,op,tagged,prior)\n',
                   (SRC/'disk_init_futex_time_v1.inc.hepta').read_bytes())
    adapter += (SRC/'disk_init_futex_read_v1.inc.hepta').read_bytes()
    return program, adapter
