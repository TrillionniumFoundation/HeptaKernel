#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the sleep return site and request to the active timer record."""
from compose_disk_init_nanosleep import SRC, once


def compose(program):
    def edit(fn, before, after):
        nonlocal program
        start = program.index(b'fn '+fn+b'(')
        end = program.index(b'\nend\n', start)
        body = once(program[start:end], before, after)
        program = program[:start]+body+program[end:]

    # The two-byte SYSCALL must fit below the continuation, inside
    # the init text page after its ELF headers. Keep poll's fixed RIP.
    edit(b'f31', b'  g:bool = compare.eq(pc,ip)',
         b'''  poll_pc:bool = compare.eq(pc,ip)
  sleep_pc:bool = call(fp,pc) {"function":"f71"}
  plain_pc:u64 = select(poll_pc,one,zero)
  relative_pc:u64 = select(sleep_pc,one,zero)
  assigned_pc:u64 = select(relative_wait,relative_pc,plain_pc)
  g:bool = compare.eq(assigned_pc,one)''')
    edit(b'f66', b'  yes:bool = compare.eq(nr,sleep)',
         b'''  _ = call(frame,nr) {"function":"f72"}
  yes:bool = compare.eq(nr,sleep)''')
    # A single saved frame is also used by poll and futex.
    edit(b'f37', b'  e:bool = compare.eq(pc,expected_ip)',
         b'''  clock_page:u64 = const() {"value":5054464}
  duration_at:u64 = const() {"value":1088}
  duration:u64 = call(clock_page,duration_at) {"function":"load64"}
  standard:bool = compare.eq(duration,z)
  usual:bool = compare.eq(pc,expected_ip)
  bound_pc:bool = call(frame) {"function":"f73"}
  regular_pc:u64 = select(usual,one,z)
  sleep_pc:u64 = select(bound_pc,one,z)
  required_pc:u64 = select(standard,regular_pc,sleep_pc)
  e:bool = compare.eq(required_pc,one)''')
    edit(b'f64', b'  ok:bool = bool.and(owner,budget)',
         b'''  suspended:u64 = const() {"value":5052672}
  binding:bool = call(suspended) {"function":"f73"}
  ready:bool = bool.and(owner,budget)
  ok:bool = bool.and(ready,binding)''')
    return program+(SRC / 'disk_init_sleep_sites_v1.inc.hepta').read_bytes()
