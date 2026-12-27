#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recycle sleep history independently of the scheduler ticket generation."""
from compose_disk_init_nanosleep import SRC, once

# A task generation starts at ten and occupies the high 40 bits.
MAX_WAITS = (1 << 40) - 1 - 10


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

    limit(b'f24', b'bound', 64, 2*MAX_WAITS)
    limit(b'f34', b'bound', 64, 2*MAX_WAITS)
    limit(b'f31', b'turn_cap', 64, 2*MAX_WAITS)
    limit(b'f36', b'limit', 64, 2*MAX_WAITS)
    limit(b'f68', b'max_turn', 64, 2*MAX_WAITS)
    for name in (b'f55', b'f57', b'f69'):
        limit(name, b'limit', 32, MAX_WAITS)
    # f35 still enforces the bounded poll countdown. The sleep branch
    # verifies its own ticket sequence and previous HPET event.
    edit(b'f57', b'  distance:u64 = int.mul.wrap(index,size)',
         b'''  mask:u64 = const() {"value":31}
  row_index:u64 = bit.and(index,mask)
  distance:u64 = int.mul.wrap(row_index,size)''')
    edit(b'f68', b'  owner:bool = bool.and(live,sleep)',
         b'''  completed:u64 = int.shr.checked(step,unit)
  chain:bool = call(completed) {"function":"f70"}
  legacy:bool = bool.and(live,sleep)
  owner:bool = bool.and(legacy,chain)''')
    return program+(SRC / 'disk_init_sleep_ring_v1.inc.hepta').read_bytes()
