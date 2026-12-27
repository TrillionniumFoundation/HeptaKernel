#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Allow a resumed user to exit from another site in the mapped page."""
from compose_disk_init_nanosleep import SRC, once


def compose(program):
    start = program.index(b'fn f23(')
    end = program.index(b'\nend\n', start)
    # Keep the phase checks before this point and validate the current
    # runnable ticket in f24 before either slot can be retired.
    body = once(program[start:end], b'  checked:bool = bool.and(p,r)',
                b'''  marked:bool = bool.and(p,r)
  checked:bool = call(ptr,rows,old,end,marked) {"function":"f81"}''')
    return program[:start]+body+program[end:]+(SRC/'disk_init_sleep_exit_v1.inc.hepta').read_bytes()
