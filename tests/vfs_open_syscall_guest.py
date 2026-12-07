#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact isolated openat fixture derivation and complete raw observation parser."""
from __future__ import annotations
from pathlib import Path
import struct
from test_x86_vfs_syscall_frame import SAVED, RAW, sha

ROOT = Path(__file__).resolve().parents[1]
SOURCE = 'src/x86_vfs_open_syscalls.hepta'
FIXTURE = 'tests/fixtures/vfs_native_open_syscalls.inc.S'
FLAG = 'HEPTAKERNEL_NATIVE_VFS_OPEN_SYSCALLS'
KINDS = {'q': 224, 'u': 4096, 'b': None, 'j': 16, 'v': 4096, 's': None, 'w': 224}


def derive(out):
    name = 'arch/x86_64/vfs_guest_open.inc.S'; path = ROOT / name; before = path.read_bytes()
    a = before.index(b'gopen_open:\n'); b = before.index(b'gopen_dup:\n', a)
    old = before[a:b]
    new = (b'#ifdef ' + FLAG.encode() + b'\n#include "../../' + FIXTURE.encode() + b'"\n#else\n' + old + b'#endif\n')
    after = before[:a] + new + before[b:]
    a = after.index(b'gopen_metadata:\n'); b = after.index(b'gopen_plan:\n', a)
    metadata = after[a:b]
    after = after[:a] + b'#ifndef ' + FLAG.encode() + b'\n' + metadata + b'#endif\n' + after[b:]
    old_include = b'#include "vfs_guest_open_otrunc.inc.S"'
    assert after.count(old_include) == 1
    after = after.replace(old_include, b'#ifndef ' + FLAG.encode() + b'\n' + old_include + b'\n#endif')
    path.write_bytes(after)
    original = out / 'open-original' / name; derived = out / 'open-derived' / name
    original.parent.mkdir(parents=True, exist_ok=True); derived.parent.mkdir(parents=True, exist_ok=True)
    original.write_bytes(before); derived.write_bytes(after)
    return dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
                original=str(original), derived=str(derived),
                replacements=[dict(old=old.decode(), new=new.decode()),
                    dict(old=metadata.decode(), new=(b'#ifndef ' + FLAG.encode() + b'\n' + metadata + b'#endif\n').decode()),
                    dict(old=old_include.decode(), new=(b'#ifndef ' + FLAG.encode() + b'\n' + old_include + b'\n#endif').decode())])


def split_records(raw, state_bytes):
    at = 0; ordinary = []; opens = []; current = []
    while at < len(raw):
        assert at + 9 <= len(raw)
        kind = chr(raw[at]); size = struct.unpack_from('<Q', raw, at + 1)[0]; end = at + 9 + size
        assert end <= len(raw)
        if kind in KINDS:
            expected_kind = ('q', 'u', 'b', 'j', 'v', 's', 'w')[len(current)]
            assert kind == expected_kind and size == (state_bytes if KINDS[kind] is None else KINDS[kind])
            current.append(raw[at + 9:end])
            if kind == 'w':
                q, user, before, result, after_user, after, after_q = current; phase, value = struct.unpack('<2Q', result)
                assert user == after_user and q == after_q
                assert q[:8] == struct.pack('<Q', 257)
                opens.append(dict(phase=phase, result=value, request=q, user=user, before=before, after=after))
                current = []
        else:
            assert not current, ('interleaved open record', kind, len(current))
            ordinary.append(raw[at:end])
        at = end
    assert not current
    return b''.join(ordinary), opens


def request_matches_raw(q, raw_frame, catalog):
    values = dict(zip(RAW, struct.unpack('<20Q', raw_frame)))
    expected = struct.pack('<16Q', *(values[name] for name in SAVED)) + catalog
    assert q == expected


def summarize(record):
    return {name: sha(record[name]) for name in ('request', 'user', 'before', 'after')} | {
        'phase': record['phase'], 'result': record['result'],
        'canonical_bytes': len(record['before']), 'user_bytes_unchanged': True,
        'request_and_namespace_unchanged': True}
