#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the dense seek extension to its unchanged scalar-owner functions."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

import vfs_scalar_syscall_support as scalar

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_dense_seek_syscalls.hepta'
ORIGINAL = scalar.SOURCE
LINUX_COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
LINUX_BLOB = 'ccaaa454dce0240a38c1cb0fa88896dd347b541f'
LINUX_SHA256 = '3b0f4859b379dce907d3836354bbc1d1fd8af98b84189630125126021f343f23'
sha = lambda data: hashlib.sha256(data).hexdigest()


def blocks(body):
    return dict((name, text) for text, name in re.findall(
        r'^(block ([A-Za-z_][A-Za-z_0-9]*)\(.*?)(?=^block |^end\n)', body, re.M | re.S))


def binding():
    original_binding = scalar.binding()
    raw, prior = SOURCE.read_bytes(), ORIGINAL.read_bytes()
    current, original = scalar.bodies(raw.decode()), scalar.bodies(prior.decode())
    assert set(current) == (set(original) - {'vfs_scalar_syscalls'}) | {'vfs_dense_seek_syscalls'}
    assert current['vfs_dense_seek_syscalls'] == original['vfs_scalar_syscalls'].replace(
        'fn vfs_scalar_syscalls(', 'fn vfs_dense_seek_syscalls(', 1)
    common = sorted(set(original) - {'vfs_scalar_syscalls', 'vo_seek_owner'})
    assert all(current[name] == original[name] for name in common), 'retained function changed'
    old_blocks, new_blocks = blocks(original['vo_seek_owner']), blocks(current['vo_seek_owner'])
    unchanged_blocks = sorted(set(old_blocks) - {'origin', 'position'})
    assert all(new_blocks[name] == old_blocks[name] for name in unchanged_blocks)
    assert set(new_blocks) - set(old_blocks) == {'ordinary', 'dense', 'dense_position', 'no_region'}
    record = dict(source_sha256=sha(raw), original_source_sha256=sha(prior),
                  original_scalar_binding=original_binding, source_bytes=len(raw),
                  unchanged_functions=common, unchanged_seek_blocks=unchanged_blocks,
                  changed_seek_blocks=['origin', 'position'],
                  new_seek_blocks=['ordinary', 'dense', 'dense_position', 'no_region'],
                  function_count=len(current), blocks=len(re.findall(r'^block ', raw.decode(), re.M)),
                  instructions=len(re.findall(r'^  ', raw.decode(), re.M)),
                  shapes={'saved': 128, 'reply': 96, 'state': 8992},
                  syscall=8, dense_origins=[3, 4], result='full u64 at reply[0:8]; remaining 88 bytes zero',
                  scope='exclusive canonical dense RAM inode; all bytes below EOF are data',
                  sparse_extent_equivalence=False, full_linux_acceptance='HOLD')
    assert record['function_count'] < 128 and record['blocks'] < 1536
    assert record['instructions'] < 8192 and len(raw) < 1048576
    return record


def linux_basis(path):
    raw = Path(path).read_bytes()
    assert sha(raw) == LINUX_SHA256 and len(raw) == 44809
    assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == LINUX_BLOB
    lock = ROOT / 'compatibility/linux-source-lock.json'
    assert json.loads(lock.read_bytes())['linux']['commit'] == LINUX_COMMIT
    text = raw.decode()
    seek = text[text.index('static off_t ksys_lseek('):text.index('#ifdef CONFIG_COMPAT', text.index('static off_t ksys_lseek('))]
    ordered = ['if (fd_empty(f))', 'return -EBADF;', 'if (whence <= SEEK_MAX)', 'vfs_llseek(']
    assert [seek.index(s) for s in ordered] == sorted(seek.index(s) for s in ordered)
    generic = text[text.index('static int must_set_pos('):text.index('EXPORT_SYMBOL(generic_file_llseek_size);')]
    assert generic.count('if ((unsigned long long)*offset >= eof)') == 2
    assert 'case SEEK_DATA:' in generic and 'case SEEK_HOLE:' in generic
    assert '*offset = eof;' in generic
    return dict(commit=LINUX_COMMIT, path='fs/read_write.c', git_blob_sha1=LINUX_BLOB,
                source_sha256=LINUX_SHA256, source_bytes=len(raw), source_lock_sha256=sha(lock.read_bytes()),
                relevant_lines=[[122, 138], [161, 187], [395, 415]],
                url=f'https://github.com/gregkh/linux/blob/{LINUX_COMMIT}/fs/read_write.c',
                expected_error_order=['low32 FD lookup', 'low32 origin validity', 'unsigned DATA/HOLE EOF bound'],
                pinned_kernel_executed=False)
