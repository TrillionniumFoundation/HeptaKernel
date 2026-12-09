#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind readonly positional admission to the retained native positional owner."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re
from vfs_scalar_syscall_support import bodies
import vfs_exec_pio_syscall_support as retained

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_pio_preflight.hepta'
ENTRY = 'vfs_pio_preflight'
HEADER = 'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(vfs_pio_preflight)\n'
sha = lambda data: hashlib.sha256(data).hexdigest()


def helper_bodies(entry):
    original = bodies(retained.SOURCE.read_text())
    required = set(re.findall(r'"function":"([A-Za-z_0-9]+)"', entry))
    while True:
        expanded = required | {
            target for name in required
            for target in re.findall(r'"function":"([A-Za-z_0-9]+)"', original[name])}
        if expanded == required:
            break
        required = expanded
    selected = {name: body for name, body in original.items() if name in required}
    assert all(not re.search(r'effects\([^)]*\bwrite\b', body)
               and 'buffer.store(' not in body for body in selected.values())
    return selected


def binding():
    source = SOURCE.read_bytes()
    functions = bodies(source.decode())
    entry = functions[ENTRY]
    helpers = helper_bodies(entry)
    assert set(functions) == {ENTRY} | set(helpers)
    assert all(functions[name] == body for name, body in helpers.items())
    assert source == (HEADER + entry + ''.join(helpers.values())).encode()
    assert 'effects(read,trap)' in entry and 'buffer.store(' not in entry
    return dict(source_sha256=sha(source), source_bytes=len(source),
                source_entry=ENTRY, request_bytes=136, state_bytes=9024,
                result_bits=64, unchanged_readonly_helpers=list(helpers),
                original_source_sha256=sha(retained.SOURCE.read_bytes()),
                original_binding=retained.binding(),
                opaque_suffix_is_not_read=True, user_address_is_not_dereferenced=True,
                uses_shared_cursor=False, requires_ofd_generation_headroom=False,
                owner_publication=False, guest_executions=0)
