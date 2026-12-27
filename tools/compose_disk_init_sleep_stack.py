#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Carry the current user stack and arithmetic flags through a sleep."""
from compose_disk_init_nanosleep import SRC, once


def compose(program):
    def edit(fn, before, after):
        nonlocal program
        start = program.index(b'fn '+fn+b'(')
        end = program.index(b'\nend\n', start)
        body = once(program[start:end], before, after)
        program = program[:start]+body+program[end:]

    edit(b'f31', b'  h:bool = compare.eq(stack,sp)',
         b'''  poll_stack:bool = compare.eq(stack,sp)
  context_ok:bool = call(fp) {"function":"f74"}
  original_stack:u64 = select(poll_stack,one,zero)
  sleep_stack:u64 = select(context_ok,one,zero)
  stack_ok:u64 = select(relative_wait,sleep_stack,original_stack)
  h:bool = compare.eq(stack_ok,one)''')
    edit(b'f72', b'  _ = call(base,pc_record,saved_pc) {"function":"store64"}',
         b'''  _ = call(frame,sleeping) {"function":"f75"}
  _ = call(base,pc_record,saved_pc) {"function":"store64"}''')
    edit(b'f73', b'  valid:bool = bool.and(location,identity)',
         b'''  registers:bool = call(frame) {"function":"f76"}
  request:bool = bool.and(location,identity)
  valid:bool = bool.and(registers,request)''')
    # For a sleeping frame, f73 above includes the exact stack and flags
    # comparison. Preserve the old poll and futex context checks.
    edit(b'f37', b'  gh:bool = bool.and(g,h)',
         b'''  ordinary:bool = bool.and(g,h)
  legacy:u64 = select(ordinary,one,z)
  switched:u64 = select(standard,legacy,sleep_pc)
  gh:bool = compare.eq(switched,one)''')
    return program+(SRC/'disk_init_sleep_stack_v1.inc.hepta').read_bytes()
