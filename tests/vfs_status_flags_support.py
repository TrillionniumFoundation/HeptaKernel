#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the new status-flags owner's graph helpers to the retained scalar owner."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_status_flags_syscalls.hepta'
ORIGINAL = ROOT / 'src/x86_vfs_scalar_syscalls.hepta'
MARKER = 'fn sf_result('


def bodies(text):
    return {name: body for body, name in re.findall(
        r'^(fn ([A-Za-z_][A-Za-z_0-9]*)\(.*?^end\n)', text, re.M | re.S)}


def retained_helpers():
    text = ORIGINAL.read_text()
    available = bodies(text)
    selected = {'vs_result', 'vo_state_valid', 'vo_fd_valid', 'vo_ofd_base',
                'vo_field', 'vo_request_at', 'vo_put'}
    while True:
        needed = {name for old in selected for name in re.findall(
            r'"function":"([A-Za-z_0-9]+)"', available[old])}
        if needed <= selected:
            break
        selected |= needed
    names = {name: 'sf_result' if name == 'vs_result' else 'sf_' + name[3:]
             for name in selected}
    parts = []
    for name, body in available.items():
        if name not in selected:
            continue
        for old, new in names.items():
            body = body.replace('fn ' + old + '(', 'fn ' + new + '(')
            body = body.replace('"function":"' + old + '"', '"function":"' + new + '"')
        parts.append(body)
    return ''.join(parts), names


def binding():
    source = SOURCE.read_text()
    helpers, names = retained_helpers()
    assert source.count(MARKER) == 1
    assert source[source.index(MARKER):] == helpers, 'retained graph/result helper body changed'
    functions = bodies(source)
    assert len(functions) < 128
    assert len(re.findall(r'^block ', source, re.M)) < 1536
    assert len(re.findall(r'^  ', source, re.M)) < 8192
    return {'source_sha256': hashlib.sha256(source.encode()).hexdigest(),
            'original_source_sha256': hashlib.sha256(ORIGINAL.read_bytes()).hexdigest(),
            'helper_source_sha256': hashlib.sha256(helpers.encode()).hexdigest(),
            'names_only_adaptation': names, 'function_count': len(functions),
            'blocks': len(re.findall(r'^block ', source, re.M))}
