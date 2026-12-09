#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source binding for native close_range's existing canonical graph helpers."""
from __future__ import annotations
import copy
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_close_range_syscalls.hepta'
OWNER = ROOT / 'src/x86_vfs_lifecycle_syscalls.hepta'


def model_range(initial, first, last, flags):
    """Pure transition over a well-formed canonical Model; no input mutation."""
    result = copy.deepcopy(initial)
    first, last, flags = (value & 0xffffffff for value in (first, last, flags))
    if flags & ~6 or first > last:
        return -22, result
    if flags & 2:
        return -95, result
    assert len(result.fds) == len(result.ofds) == 8
    selected = [fd for fd, (_, obj, _) in enumerate(result.fds)
                if obj is not None and first <= fd <= last]
    if flags == 4:
        for fd in selected:
            result.fds[fd][2] = True
        return 0, result
    maximum = (1 << 64) - 1
    counts = [sum(result.fds[fd][1] == obj for fd in selected) for obj in range(8)]
    if any(result.fds[fd][0] == maximum for fd in selected) or any(
            row[0] > maximum - count for row, count in zip(result.ofds, counts)):
        return -75, result
    for fd in selected:
        result.fds[fd] = [result.fds[fd][0] + 1, None, False]
    for obj, (row, count) in enumerate(zip(result.ofds, counts)):
        if count:
            row[0] += count
            row[5] -= count
            if not row[5]:
                result.ofds[obj] = [row[0], None, 0, 0, 0, 0]
    return 0, result


def bodies(source):
    return {name: body for body, name in re.findall(
        r'^(fn ([A-Za-z_0-9]+)\(.*?^end\n)', source, re.M | re.S)}


def binding():
    source, owner = SOURCE.read_text(), OWNER.read_text()
    actual, original = bodies(source), bodies(owner)
    helper_names = {'lc_result', 'lc_state_valid', 'lc_request_at', 'lc_state_at',
                    'lc_field', 'lc_put', 'lc_ofd_base', 'lc_put_ofd'}
    while True:
        calls = {name for parent in helper_names for name in
                 re.findall(r'"function":"([A-Za-z_0-9]+)"', original[parent])}
        if calls <= helper_names:
            break
        helper_names |= calls
    for name in helper_names:
        new_name = name.replace('lc_', 'cr_')
        assert actual[new_name] == original[name].replace('lc_', 'cr_'), name
    return dict(source_sha256=hashlib.sha256(source.encode()).hexdigest(),
                owner_sha256=hashlib.sha256(owner.encode()).hexdigest(),
                unchanged_helpers=sorted(helper_names),
                transformation='function and helper prefix lc_ -> cr_ only')
