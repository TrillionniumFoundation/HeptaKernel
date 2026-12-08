#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind positional coordination to unchanged graph, pin and byte-copy owners."""
from pathlib import Path
import hashlib

from vfs_scalar_syscall_support import bodies
import vfs_exec_io_syscall_support as sequential

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_exec_pio_syscalls.hepta'
ADMIT = ROOT / 'src/x86_guest_pio_admit.hepta'


def binding():
    data = SOURCE.read_bytes()
    functions = bodies(data.decode())
    inherited = bodies(sequential.SOURCE.read_text())
    inherited.update(bodies(ADMIT.read_text()))
    assert all(functions[name] == body for name, body in inherited.items())
    assert set(functions) == set(inherited) | {
        'vfs_exec_pio_syscalls', 'pio_user_range', 'pio_decide', 'pio_publish_direct'}
    return {
        'source_sha256': hashlib.sha256(data).hexdigest(),
        'source_bytes': len(data),
        'function_count': len(functions),
        'block_count': data.count(b'\nblock '),
        'sequential_binding': sequential.binding(),
        'positional_admission_sha256': hashlib.sha256(ADMIT.read_bytes()).hexdigest(),
        'unchanged_functions': sorted(inherited),
        'saved_offset_register': 'R10 at byte 64 of saved128',
        'numeric_user_range_limit': (1 << 47) - 4096,
        'numeric_range_precedes_positive_offset_overflow': True,
        'mapped_window_follows_positive_offset_overflow': True,
        'state_bytes': 9024,
        'fd_ofd_and_pin_stores': False,
        'public_result': 'signed 32-bit errno or count 0..4096',
        'scope': 'exclusive canonical owner and one already mapped user page',
    }
