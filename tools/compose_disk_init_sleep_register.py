#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep user R12 separate from the poll countdown."""
from compose_disk_init_nanosleep import SRC, once


def compose(program):
    def edit(fn, before, after):
        nonlocal program
        start = program.index(b'fn '+fn+b'(')
        end = program.index(b'\nend\n', start)
        body = once(program[start:end], before, after)
        program = program[:start]+body+program[end:]

    edit(b'f31', b'  single:bool = compare.eq(counter,zero)',
         b'''  blank_count:bool = compare.eq(counter,zero)
  single:bool = bool.or(relative_wait,blank_count)''')
    edit(b'f35', b'  remaining:u64 = call(frame,counter_at) {"function":"load64"}',
         b'''  saved:u64 = call(frame,counter_at) {"function":"load64"}
  remaining:u64 = call(frame,saved) {"function":"f77"}''')
    edit(b'f72', b'  _ = call(frame,sleeping) {"function":"f75"}',
         b'''  _ = call(frame,sleeping) {"function":"f75"}
  count_at:u64 = const() {"value":24}
  count_record:u64 = const() {"value":1160}
  counter:u64 = call(frame,count_at) {"function":"load64"}
  saved_count:u64 = select(sleeping,counter,empty)
  _ = call(base,count_record,saved_count) {"function":"store64"}''')
    edit(b'f33', b'  budget:u64 = select(unissued,saved_count,original_budget)',
         b'''  clock:u64 = const() {"value":5054464}
  precise_at:u64 = const() {"value":1088}
  precise:u64 = call(clock,precise_at) {"function":"load64"}
  polling:bool = compare.eq(precise,nil)
  effective:u64 = select(polling,saved_count,nil)
  budget:u64 = select(unissued,effective,original_budget)''')
    edit(b'f64', b'  d:bool = compare.eq(counter,nil)',
         b'''  binding_base:u64 = const() {"value":5054464}
  count_record:u64 = const() {"value":1160}
  preserved:u64 = call(binding_base,count_record) {"function":"load64"}
  d:bool = compare.eq(counter,preserved)''')
    edit(b'f36', b'  done:bool = bool.and(final,empty)',
         b'''  finished:bool = bool.or(sleep_end,empty)
  done:bool = bool.and(final,finished)''')
    return program+(SRC/'disk_init_sleep_register_v1.inc.hepta').read_bytes()
