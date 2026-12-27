#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse the active counter for consecutive relative sleeps of a live thread."""
from compose_disk_init_nanosleep import SRC, once


def compose(program):
    start = program.index(b'fn f31(')
    end = program.index(b'fn f33(', start)
    body = program[start:end]
    body = once(body, b'  fresh:bool = bool.and(first,single)',
                b'''  resumed:bool = bool.and(prior_sleep,single)
  initial:bool = bool.and(first,single)
  fresh:bool = bool.or(initial,resumed)''')
    body = once(body, b'  cd:bool = bool.and(c,d)',
                b'''  completed_sleep:bool = call(base,turn,used) {"function":"f68"}
  turn_cap:u64 = const() {"value":64}
  remaining_slots:bool = compare.lt(turn,turn_cap)
  prior_sleep:bool = bool.and(completed_sleep,remaining_slots)
  repeat:bool = bool.and(relative_wait,prior_sleep)
  admissible:bool = bool.or(c,repeat)
  cd:bool = bool.and(admissible,d)''')
    program = program[:start]+body+program[end:]
    program = once(program, b'  final:bool = compare.eq(rounds,total)',
                   b'''  poll_end:bool = compare.eq(rounds,total)
  first_at:u64 = const() {"value":856}
  began:u64 = call(base,first_at) {"function":"load64"}
  sleep_end:bool = call(base,count,began) {"function":"f68"}
  final:bool = bool.or(poll_end,sleep_end)''')
    # Both the initial mapping and subsequent samples round up to 10 ns.
    start = program.index(b'fn f55(')
    end = program.index(b'fn f57(', start)
    body = program[start:end]
    body = once(body, b'  unit:u64 = const() {"value":1000000}\n', b'')
    body = once(body, b'  ns:u64 = int.mul.wrap(ms,unit)\n', b'')
    body = body.replace(b'ms:u64,tick:u64)', b'ns:u64,tick:u64)')
    body = once(body, b'  delta:u64 = int.div.checked(duration,ten)',
                b'''  pad:u64 = const() {"value":9}
  rounded:u64 = int.add.wrap(duration,pad)
  delta:u64 = int.div.checked(rounded,ten)''')
    program = program[:start]+body+program[end:]
    program = once(program, b'  ordinary:u64 = call(millis,started) {"function":"f55"}',
                   b'''  unit:u64 = const() {"value":1000000}
  timeout:u64 = int.mul.wrap(millis,unit)
  ordinary:u64 = call(timeout,started) {"function":"f55"}''')
    program = once(program, b'call(nanos,begin) {"function":"f49"}',
                   b'call(nanos,begin) {"function":"f55"}')
    program = once(program, b'  c:bool = compare.eq(step,one)\n  d:bool = compare.eq(counter,nil)',
                   b'''  c:bool = call(step) {"function":"f69"}
  d:bool = compare.eq(counter,nil)''')
    start = program.index(b'fn f66(')
    tail = once(program[start:], b'block done()\n  ret()',
                b'''block done()
  page:u64 = const() {"value":5054464}
  none:u64 = const() {"value":0}
  old_tag:u64 = const() {"value":1096}
  old_id:u64 = const() {"value":1104}
  old_ptr:u64 = const() {"value":1112}
  _ = call(page,old_tag,none) {"function":"store64"}
  _ = call(page,old_id,none) {"function":"store64"}
  _ = call(page,old_ptr,none) {"function":"store64"}
  ret()''')
    return program[:start]+tail+(SRC / 'disk_init_sleep_series_v1.inc.hepta').read_bytes()
