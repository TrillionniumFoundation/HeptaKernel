#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Convert bounded timespec values and keep poll and sleep deadlines distinct."""
from compose_disk_init_nanosleep import SRC, once

# The top 4095 words carry negative syscall errors in the adapter.
MAX_SLEEP_NS = (1 << 63)-4096


def route(adapter):
    adapter = once(adapter, b'  cap:u64 = const() {"value":60000000}',
                   b'  cap:u64 = const() {"value":9223372036854771712}')
    begin = adapter.index(b'  short_seconds:bool')
    end = adapter.index(b'  limited:u64', begin)
    return adapter[:begin]+(SRC/'disk_init_sleep_seconds_v1.inc.hepta').read_bytes()+adapter[end:]


def compose(program):
    def edit(fn, before, after):
        nonlocal program
        start = program.index(b'fn '+fn+b'(')
        end = program.index(b'\nend\n', start)
        body = once(program[start:end], before, after)
        program = program[:start]+body+program[end:]

    def limit(fn, name, old, new):
        def field(n):
            return name+b':u64 = const() {"value":'+str(n).encode()+b'}'
        edit(fn, field(old), field(new))

    limit(b'f31', b'maximum', 60000000, MAX_SLEEP_NS)
    limit(b'f64', b'cap', 60000000, MAX_SLEEP_NS)
    edit(b'f31', b'  l:bool = compare.le(delay,limit)',
         b'''  short:bool = compare.le(delay,limit)
  l:bool = bool.or(relative_wait,short)''')
    edit(b'f32', b'  f:bool = compare.le(ms,max_ms)',
         b'''  clock_page:u64 = const() {"value":5054464}
  precise_at:u64 = const() {"value":1088}
  precise_ns:u64 = call(clock_page,precise_at) {"function":"load64"}
  largest:u64 = const() {"value":9223372036854771712}
  tagged:bool = compare.ge(precise_ns,one)
  bounded_ns:bool = compare.le(precise_ns,largest)
  precise:bool = bool.and(tagged,bounded_ns)
  short:bool = compare.le(ms,max_ms)
  f:bool = bool.or(precise,short)''')
    edit(b'f33', b'  room:bool = compare.le(ticks,maximum)',
         b'''  end:u64 = int.add.wrap(ticks,span)
  top:u64 = const() {"value":18446744073709551615}
  headroom:bool = compare.lt(end,top)
  forward:bool = compare.gt(end,ticks)
  previous:bool = compare.le(ticks,maximum)
  capacity:bool = bool.and(headroom,forward)
  room:bool = bool.and(capacity,previous)''')
    for fn, origin in ((b'f49', b'origin'), (b'f55', b'now')):
        line = b'  grows:bool = compare.gt(deadline,'+origin+b')'
        edit(fn, line, line.replace(b'grows:', b'advances:')+b'''
  error_floor:u64 = const() {"value":18446744073709551605}
  finite:bool = compare.lt(deadline,error_floor)
  grows:bool = bool.and(advances,finite)''')
    return program
