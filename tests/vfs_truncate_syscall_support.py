#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact binding of native ftruncate's canonical readers and pin adapters."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re

from vfs_scalar_syscall_support import bodies, namespace

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_truncate_syscalls.hepta'
OWNER = ROOT / 'src/vfs_open_owner.hepta'
EXEC = ROOT / 'src/vfs_exec_image.hepta'
MARKER = 'fn tr_state_valid('
sha = lambda value: hashlib.sha256(value).hexdigest()


def adapters():
    original = bodies(OWNER.read_text())
    selected = {'state_valid', 'fd_valid', 'request_at', 'state_at', 'field',
                'ofd_base', 'inode_base', 'put', 'clear_reply'}
    while True:
        needed = {name for fn in selected for name in
                  re.findall(r'"function":"([A-Za-z_0-9]+)"', original[fn])}
        if needed <= selected:
            break
        selected |= needed
    chunks = [namespace(body, 'tr_', original) for name, body in original.items()
              if name in selected]
    pins = bodies(EXEC.read_text())
    edits = {}
    for name in ('exec_pin_valid', 'exec_writable'):
        body = pins[name]
        typed = []
        def convert(match):
            before = match.group(0)
            after = before[:-3] + 'mutbuf'
            typed.append({'old': before, 'new': after})
            return after
        body = re.sub(r'\b[A-Za-z_0-9]+_s:u64\b', convert, body)
        body = body.replace('effects(privilege,atomic,read,write,trap)', 'effects(read,trap)')
        body = namespace(body, 'tr_', set(original) | set(pins))
        chunks.append(body)
        edits[name] = {'typed_state_parameters': typed,
                       'effects': 'read,trap; bounded mutbuf instead of raw address',
                       'predicate_and_control_flow_unchanged': True}
    result = ''.join(chunks)
    return result, dict(owner_sha256=sha(OWNER.read_bytes()),
                        exec_sha256=sha(EXEC.read_bytes()),
                        unchanged_owner_functions=sorted(selected), pin_adapters=edits,
                        adapters_sha256=sha(result.encode()))


def binding():
    data = SOURCE.read_bytes()
    text = data.decode()
    tail, record = adapters()
    assert text.count(MARKER) == 1 and text[text.index(MARKER):] == tail
    record.update(source_sha256=sha(data), source_bytes=len(data),
                  functions=len(bodies(text)), blocks=text.count('\nblock '),
                  operation_lines=len(re.findall(r'^  ', text, re.M)),
                  syscall=77, saved_fd_offset=24, saved_length_offset=32,
                  shapes={'saved': 128, 'reply': 96, 'state': [8992, 9024]},
                  reply='u64 Linux result at byte 0; remaining 88 bytes zero',
                  view_shape_refusal='status 1 and every buffer unchanged',
                  exclusive_state_owner=True, pin_bytes_read_only=True,
                  profile_capacity=4096, full_linux_acceptance='HOLD')
    assert record['functions'] < 128 and record['blocks'] < 1536
    assert record['operation_lines'] < 8192 and len(data) < 1048576
    return record
