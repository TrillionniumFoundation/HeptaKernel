#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the fstat owner's immutable graph readers to existing HIA owners."""
from __future__ import annotations

import hashlib
from pathlib import Path
import re

from vfs_scalar_syscall_support import bodies, namespace

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_fstat.hepta'
OWNER = ROOT / 'src/vfs_open_owner.hepta'
EXEC = ROOT / 'src/vfs_exec_image.hepta'
MARKER = 'fn fstat_state_valid('
HEADER = b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(native_vfs_fstat)\n'
sha = lambda data: hashlib.sha256(data).hexdigest()


def retained_helpers():
    """Change names and read-only buffer types, never validation predicates."""
    available = bodies(OWNER.read_text())
    selected = {'state_valid', 'fd_valid', 'request_at', 'state_at', 'field',
                'ofd_base', 'inode_base'}
    while True:
        needed = {name for old in selected for name in
                  re.findall(r'"function":"([A-Za-z_0-9]+)"', available[old])}
        if needed <= selected:
            break
        selected |= needed
    chunks = [namespace(body, 'fstat_', available).replace(':mutbuf', ':readbuf')
              for name, body in available.items() if name in selected]
    pins = bodies(EXEC.read_text())
    for name in ('exec_pin_valid', 'exec_writable'):
        body = re.sub(r'\b([A-Za-z_0-9]+_s):u64\b', r'\1:readbuf', pins[name])
        body = body.replace('effects(privilege,atomic,read,write,trap)', 'effects(read,trap)')
        chunks.append(namespace(body, 'fstat_', set(available) | set(pins)))
    helper = ''.join(chunks)
    assert 'buffer.store' not in helper and ':mutbuf' not in helper
    return helper, dict(owner_sha256=sha(OWNER.read_bytes()),
                        execution_pin_owner_sha256=sha(EXEC.read_bytes()),
                        retained_graph_functions=sorted(selected),
                        helper_sha256=sha(helper.encode()),
                        predicate_and_control_flow_unchanged=True,
                        all_state_arguments_readbuf=True)


def binding():
    source = SOURCE.read_bytes()
    assert source.startswith(HEADER)
    text = source.decode()
    helper, record = retained_helpers()
    assert text.count(MARKER) == 1 and text[text.index(MARKER):] == helper
    functions = bodies(text)
    assert all(name == 'native_vfs_fstat' or name.startswith('fstat_') for name in functions)
    assert len(functions) < 128 and text.count('\nblock ') < 1536
    record.update(source_sha256=sha(source), source_bytes=len(source),
                  function_count=len(functions), export='native_vfs_fstat',
                  arguments=['saved:readbuf', 'user:mutbuf', 'state:readbuf'],
                  root_sizes=[128, 4096, 9024], result='u64', syscall=5,
                  syscall_number_low32=True, descriptor_low32=True,
                  output_bytes=144, output_virtual_base=0x600000,
                  metadata=dict(device=1, inode_ids=[1, 2], mode=0o100600,
                                nlink=1, uid=0, gid=0, rdev=0, blksize=4096,
                                blocks=8, times='zero; no clock metadata'),
                  full_linux_acceptance='HOLD')
    return record


def embedded_body():
    """The complete checked owner body, suitable for one composite HIA object."""
    binding()
    return SOURCE.read_bytes()[len(HEADER):]
