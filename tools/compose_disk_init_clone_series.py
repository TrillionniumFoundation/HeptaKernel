# SPDX-License-Identifier: GPL-2.0-only
"""Compile the bounded multi-lifetime extension on the shared wait profile."""
from pathlib import Path

from compose_disk_init_child_join import once

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program, adapter):
    program = once(program, b'exports(f0,f54)\n', b'exports(f0,f57)\n')
    program = once(program,
                   b'  branch known choose(ptr,clock_state,n,area,beginning,mark,timed,empty) fail()\n',
                   (SRC/'disk_init_series_tick_v1.inc.hepta').read_bytes())
    program += (SRC/'disk_init_clone_series_v1.inc.hepta').read_bytes()
    adapter = once(adapter, (SRC/'disk_init_child_tid_v1.inc.hepta').read_bytes(),
                   (SRC/'disk_init_series_tid_v1.inc.hepta').read_bytes())
    return program, adapter
