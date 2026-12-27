#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reread an independently enumerated task-pair source closure.

The caller supplies its source_paths() result, never a list derived from the
report. Counts describe a verified closure; they are not its identity check.
This supplements the native, image and observation verifiers without granting
runtime credit or replacing their saved-input and artifact checks.
"""
from __future__ import annotations

import hashlib
from pathlib import Path


def verify_source_closure(report, paths, root):
    """Require exact relative names, absolute locations, lengths and bytes."""
    root = Path(root).resolve()
    expected = {}
    for source in paths:
        path = Path(source).resolve()
        name = path.relative_to(root).as_posix()
        if name in expected:
            raise ValueError(('duplicate source path', name))
        expected[name] = path
    if not expected:
        raise ValueError('empty source closure')
    rows = report['source_inputs']
    if not isinstance(rows, dict) or set(rows) != set(expected):
        raise ValueError('source closure membership differs from source_paths()')
    for name, path in expected.items():
        raw = path.read_bytes()
        row = rows[name]
        identity = dict(path=str(path), bytes=len(raw),
                        sha256=hashlib.sha256(raw).hexdigest())
        if (not isinstance(row, dict) or type(row.get('bytes')) is not int
                or row != identity):
            raise ValueError(('source identity differs from current bytes', name))
    return len(expected)
