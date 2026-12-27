#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve all fourteen general-purpose words preceding the return value."""
from compose_disk_init_nanosleep import SRC, once


def compose(program):
    def edit(fn, before, after):
        nonlocal program
        start = program.index(b'fn '+fn+b'(')
        end = program.index(b'\nend\n', start)
        body = once(program[start:end], before, after)
        program = program[:start]+body+program[end:]

    # A sleep is owned by the active ticket. R13 and R15 are user
    # registers. Only the other paths still require the pair markers.
    edit(b'f31', b'  ef:bool = bool.and(e,f)',
         b'''  marks:bool = bool.and(e,f)
  ef:bool = bool.or(relative_wait,marks)''')
    edit(b'f72', b'  _ = call(frame,sleeping) {"function":"f75"}',
         b'''  _ = call(frame,sleeping) {"function":"f75"}
  _ = call(frame,sleeping) {"function":"f78"}''')
    edit(b'f73', b'  valid:bool = bool.and(registers,request)',
         b'''  general:bool = call(frame) {"function":"f79"}
  control:bool = bool.and(registers,request)
  valid:bool = bool.and(control,general)''')
    edit(b'f37', b'  owner:bool = bool.and(ab,cd)',
         b'''  legacy_owner:bool = bool.and(ab,cd)
  sleep_owner:bool = bool.and(a,d)
  ordinary_owner:u64 = select(legacy_owner,one,z)
  parked_owner:u64 = select(sleep_owner,one,z)
  allowed_owner:u64 = select(standard,ordinary_owner,parked_owner)
  owner:bool = compare.eq(allowed_owner,one)''')
    # f25 sets the pair handoff marker. Restore R13 only on a
    # successful timer return to the validated sleeping frame.
    edit(b'f34', b'  branch ok record(rows,stamp,nothing) fail()',
         b'''  branch ok resumed(packet,rows,stamp,nothing) fail()
block resumed(user:u64,table_ptr:u64,current_tick:u64,success:u64)
  _ = call(user) {"function":"f80"}
  jump record(table_ptr,current_tick,success)''')
    return program+(SRC/'disk_init_sleep_gpr_v1.inc.hepta').read_bytes()
