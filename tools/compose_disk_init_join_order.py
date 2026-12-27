# SPDX-License-Identifier: GPL-2.0-only
"""Support child exit before or after one parent has entered a shared wait."""
from pathlib import Path

from compose_disk_init_child_join import once

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program):
    program = once(program, b'exports(f0,f52)\n', b'exports(f0,f54)\n')
    prefix, entry, program = program.partition(b'\nfn f53(')
    if not entry or entry in program:
        raise ValueError('child exit entry')
    program = once(program, b'  branch origin validate(frame,base) fail()\n',
                   (SRC/'disk_init_child_unwaited_v1.inc.hepta').read_bytes())
    program = once(program, b'  op_ok:bool = compare.eq(op,op_expected)\n',
                   b'  private_wait:bool = compare.eq(op,op_expected)\n'
                   b'  op_shared:u64 = const() {"value":0}\n'
                   b'  shared_wait:bool = compare.eq(op,op_shared)\n'
                   b'  op_ok:bool = bool.or(private_wait,shared_wait)\n')
    program = once(program, b'  final_expected:u64 = const() {"value":0}\n',
                   b'  shared_tag:u64 = const() {"value":1}\n'
                   b'  final_expected:u64 = select(shared_wait,shared_tag,op_shared)\n')
    return prefix + entry + program + (SRC/'disk_init_join_order_v1.inc.hepta').read_bytes()
