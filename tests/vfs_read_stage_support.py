#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind read staging and commit helpers to the unchanged sequential owner."""
from __future__ import annotations

from pathlib import Path
import re

from vfs_scalar_syscall_support import bodies
import vfs_read_preflight_support as preflight

ROOT = Path(__file__).resolve().parents[1]
STAGE = ROOT / 'src/x86_vfs_read_stage.hepta'
COMMIT = ROOT / 'src/x86_vfs_read_commit.hepta'
STAGE_ENTRY = 'vfs_read_stage'
COMMIT_ENTRY = 'vfs_read_commit'
retained = preflight.retained
sha = preflight.sha


def helper_binding(path, entry, external):
    source = path.read_bytes()
    functions = bodies(source.decode())
    original = bodies(retained.SOURCE.read_text())
    required = set(re.findall(r'"function":"([A-Za-z_0-9]+)"', functions[entry])) - set(external)
    while True:
        more = required | {name for called in required for name in
                           re.findall(r'"function":"([A-Za-z_0-9]+)"', original[called])}
        if more == required:
            break
        required = more
    selected = {name: body for name, body in original.items() if name in required}
    assert set(functions) == {entry} | set(selected)
    assert all(functions[name] == body for name, body in selected.items())
    assert source.endswith(''.join(selected.values()).encode())
    return dict(source_sha256=sha(source), source_bytes=len(source), entry=entry,
                unchanged_helpers=list(selected), external=sorted(external),
                helper_bodies_sha256=sha(''.join(selected.values()).encode()))


def binding():
    return dict(stage=helper_binding(STAGE, STAGE_ENTRY, ['vfs_read_preflight']),
                commit=helper_binding(COMMIT, COMMIT_ENTRY,
                                      ['vfs_read_preflight', 'vfs_exec_io_syscalls']),
                preflight=preflight.binding(), owner=retained.binding(),
                root_sizes=[136, 4096, 9024], result_bits=64,
                numeric_user_max=(1 << 47) - 4096, stage_prefix_offset=0,
                copied_count_offset=128, stage_authoritative_publication=False,
                resident_disjoint_buffers_required=True,
                exclusive_stable_state_between_stage_copy_and_commit=True,
                native_user_fault_recovery=False, guest_executions=0,
                full_linux_acceptance='HOLD')
