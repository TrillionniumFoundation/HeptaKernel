#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the read-only FIONREAD graph helpers to their qualified predecessor."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_fionread_syscalls.hepta'
ORIGINAL = ROOT / 'src/x86_vfs_scalar_syscalls.hepta'
MARKER = 'fn fr_state_valid('


def bodies(text):
    return {name: body for body, name in re.findall(
        r'^(fn ([A-Za-z_][A-Za-z_0-9]*)\(.*?^end\n)', text, re.M | re.S)}


def retained_helpers():
    available = bodies(ORIGINAL.read_text())
    selected = {'vo_state_valid', 'vo_fd_valid', 'vo_field', 'vo_request_at'}
    while True:
        needed = {name for old in selected for name in re.findall(
            r'"function":"([A-Za-z_0-9]+)"', available[old])}
        if needed <= selected:
            break
        selected |= needed
    names = {name: 'fr_' + name[3:] for name in selected}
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
    assert source[source.index(MARKER):] == helpers
    assert 'buffer.store' not in helpers
    return {'source_sha256': hashlib.sha256(source.encode()).hexdigest(),
            'original_source_sha256': hashlib.sha256(ORIGINAL.read_bytes()).hexdigest(),
            'helper_source_sha256': hashlib.sha256(helpers.encode()).hexdigest(),
            'names_only_adaptation': names, 'function_count': len(bodies(source)),
            'canonical_graph_helpers_readonly': True}
