#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind single-call dup2/dup3 to the original owner, with explicit ABI adapters."""
from __future__ import annotations

import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_replace_syscalls.hepta'
OWNER = ROOT / 'src/vfs_open_owner.hepta'
OWNER_SHA256 = 'b08e354beb9efc18f2773cd34a2635829e5be9b6c5238eaf2cf8f43493f1c5b8'
MARKER = 'fn rp_state_valid('
LINUX_COMMIT = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
LINUX_BLOB = '628ca07dc4b179db98f0ac6e9f6d60dd7f3c5d3b'
LINUX_SHA256 = '4d06c4c911801f19846fb1e155c3eb90522c80dbc657f15212a8f7947cbeaca1'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bodies(text):
    return {name: body for body, name in re.findall(
        r'^(fn ([A-Za-z_0-9]+)\(.*?^end\n)', text, re.M | re.S)}


def owner_adapters():
    original = OWNER.read_bytes()
    assert sha(original) == OWNER_SHA256
    available = bodies(original.decode())
    adapted = dict(available)
    old = ('  descriptor_a:u32 = call(descriptor_q,descriptor_s,descriptor_row,descriptor_o32) '
           '{"function":"replace_copy"}\n'
           '  descriptor_b:u32 = call(descriptor_q,descriptor_s,descriptor_side,descriptor_o16) '
           '{"function":"replace_copy"}\n')
    new = ('  descriptor_a:u32 = call(descriptor_p,descriptor_s,descriptor_target) '
           '{"function":"rp_publish_descriptor"}\n')
    assert adapted['replace_publish'].count(old) == 1
    adapted['replace_publish'] = adapted['replace_publish'].replace(old, new)
    wanted = {'state_valid', 'plan_replace', 'replace_publish', 'clear_reply', 'request_at', 'state_at', 'put'}
    while True:
        calls = {name for parent in wanted for name in re.findall(
            r'"function":"([A-Za-z_0-9]+)"', adapted[parent])}
        assert calls - available.keys() <= {'rp_publish_descriptor'}
        more = calls & available.keys()
        if more <= wanted:
            break
        wanted |= more
    chunks = []
    for name, body in adapted.items():
        if name not in wanted:
            continue
        for oldname in sorted(available, key=len, reverse=True):
            newname = 'rp_saved_at' if oldname == 'request_at' else 'rp_' + oldname
            body = body.replace('fn ' + oldname + '(', 'fn ' + newname + '(')
            # The original planner's logical request layout is supplied by the
            # separately authored rp_request_at adapter, not by a forged view.
            body = body.replace('"function":"' + oldname + '"', '"function":"rp_' + oldname + '"')
        chunks.append(body)
    result = ''.join(chunks)
    return result, dict(
        owner_source_sha256=OWNER_SHA256,
        owner_functions=[name for name in available if name in wanted],
        unchanged_functions=[name for name in available if name in wanted and name != 'replace_publish'],
        function_renames={'prefix': 'rp_', 'original_request_at_definition': 'rp_saved_at'},
        logical_request_adapter='rp_request_at maps owner offsets 8/16/24/32/40 to operation/saved24/saved32/saved40/zero',
        publisher_change=dict(function='replace_publish', old_text=old, new_text=new,
                              retained='same-fd branch, same-OFD branch and complete reference/release blocks'),
        adapters_sha256=sha(result.encode()))


def binding():
    raw = SOURCE.read_bytes()
    text = raw.decode()
    adapters, result = owner_adapters()
    assert text.count(MARKER) == 1 and text[text.index(MARKER):] == adapters
    result.update(source_sha256=sha(raw), source_bytes=len(raw), function_count=len(bodies(text)),
                  blocks=len(re.findall(r'^block ', text, re.M)),
                  operation_and_terminator_lines=len(re.findall(r'^  ', text, re.M)))
    assert result['function_count'] < 128 and result['blocks'] < 1536
    assert result['operation_and_terminator_lines'] < 8192
    return result


def linux_basis(path):
    raw = Path(path).read_bytes()
    assert sha(raw) == LINUX_SHA256
    assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == LINUX_BLOB
    lock = __import__('json').loads((ROOT / 'compatibility/linux-source-lock.json').read_text())
    assert lock['linux']['commit'] == LINUX_COMMIT
    text = raw.decode()
    segment = text[text.index('static int ksys_dup3('):text.index('SYSCALL_DEFINE1(dup,')]
    ordered = ['if ((flags & ~O_CLOEXEC) != 0)', 'if (unlikely(oldfd == newfd))',
               'if (newfd >= rlimit(RLIMIT_NOFILE))', 'file = files_lookup_fd_locked(files, oldfd);']
    assert [segment.index(item) for item in ordered] == sorted(segment.index(item) for item in ordered)
    return dict(commit=LINUX_COMMIT, path='fs/file.c', git_blob_sha=LINUX_BLOB,
                source_sha256=LINUX_SHA256, bytes=len(raw), relevant_lines=[[1292, 1343], [1423, 1479]],
                url=f'https://github.com/gregkh/linux/blob/{LINUX_COMMIT}/fs/file.c',
                source_evidence='full file SHA256 and Git blob match the exact-commit GitHub fetch',
                error_order=['dup3 low-int flags', 'dup3 equal narrowed descriptors', 'newfd RLIMIT_NOFILE', 'source lookup'],
                dup2_same_fd='source lookup only; returns descriptor and preserves close-on-exec',
                runtime_evidence='separate actual-host raw-syscall comparison; not an execution of this pinned kernel')
