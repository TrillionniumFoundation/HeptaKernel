# SPDX-License-Identifier: GPL-2.0-only
"""Add one shared child-TID profile to the pinned disk-init clone scheduler."""
from pathlib import Path

SRC = Path(__file__).resolve().parents[1]/'src'


def once(source, pattern, value):
    if source.count(pattern) != 1:
        raise ValueError('child join composition site')
    return source.replace(pattern, value)


def compose(program, adapter):
    program = once(program, b'exports(f0,f49)\n', b'exports(f0,f52)\n')
    program = once(program, b'  branch supported check(input,child_sp) invalid(input)\n',
                   (SRC/'disk_init_child_clone_v1.inc.hepta').read_bytes())
    program += (SRC/'disk_init_child_exit_v1.inc.hepta').read_bytes()
    adapter = once(adapter, b'  branch regular bridge(input,view,system,sys) serviced(decision)\n',
                   (SRC/'disk_init_child_tid_v1.inc.hepta').read_bytes())
    return program, adapter
