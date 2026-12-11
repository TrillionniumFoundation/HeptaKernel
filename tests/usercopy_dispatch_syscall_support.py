#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Mapped syscall fixtures for the separate full-u64 native HIA dispatcher.

The six published positive sequences and their independent models are reused
unchanged. Two additional sequences use the same mapped one-byte context and
an unsupported third number with low32 equal to read or write. This dispatcher
does not implement the separate Linux signed-low32 normalization contract.
"""
from __future__ import annotations
import copy
import json
from pathlib import Path
import usercopy_syscall_support as original

vfs = original.vfs
BASE, U64 = original.BASE, original.U64
USER_CODE, USER_RESULTS, USER_STACK_TOP = original.USER_CODE, original.USER_RESULTS, original.USER_STACK_TOP
RAW_ORDER, SAVED_ORDER, SEEDS = original.RAW_ORDER, original.SAVED_ORDER, original.SEEDS


def cases():
    rows = original.cases()
    for name, number in (('unsupported-high32-read', 0x100000000),
                         ('unsupported-high32-write', 0x100000001)):
        row = copy.deepcopy(rows[0])
        row['name'] = name
        calls = [dict(call) for call in row['calls']]
        calls[2]['nr'] = number
        row['calls'] = tuple(calls)
        rows.append(row)
    assert len(rows) == 8 and all(len(row['calls']) == 3 for row in rows)
    return rows


def expected(case, return_rips):
    """Reuse the original complete-root model, changing only the raw selector.

    The old oracle's unsupported exemplar is nr39. Every unsupported selector
    has the same no-mutation/-ENOSYS result here; only the captured input RAX
    and request[0:8] contain its distinct full-u64 number. The returned RAX is
    the complete encoded errno, so its raw-after and CPL3 result remain exact.
    """
    canonical = dict(case)
    canonical['calls'] = tuple(dict(call, nr=39) if call['nr'] not in (0, 1) else dict(call)
                               for call in case['calls'])
    result = original.expected(canonical, return_rips)
    for call, row in zip(case['calls'], result):
        assert row['coordinator_called'] == (call['nr'] in (0, 1))
        row.pop('coordinator_called')
        row.update(nr=call['nr'], dispatch_called=True, read_write_request=call['nr'] in (0, 1))
        if call['nr'] not in (0, 1):
            assert row['result'] == U64 - 37 and row['admission'] is None
            row['raw_before'] = vfs.with_word(row['raw_before'], 112, call['nr'])
            row['request'] = vfs.with_word(row['request'], 0, call['nr'])
    return result


def manifest(rows):
    return dict(schema='heptakernel.usercopy-dispatch-syscall-fixtures.v1',
                pages=['rw-user-nx', 'rw-user-nx'], calls_per_guest=3,
                original_positive_cases=6, additional_mapped_unsupported_cases=2,
                selector_bits=64, linux_low32_normalization=False,
                user_stack_top=USER_STACK_TOP, full_linux_acceptance='HOLD',
                cases=[dict(name=row['name'], calls=row['calls'],
                            roots={key: dict(bytes=len(row[key]), sha256=vfs.sha(row[key]))
                                   for key in vfs.ROOT_KEYS}) for row in rows])


def write_fixtures(output, rows):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    for row in rows:
        directory = output / row['name']
        directory.mkdir()
        for key in vfs.ROOT_KEYS:
            (directory / (key + '.bin')).write_bytes(row[key])
    receipt = manifest(rows)
    (output / 'manifest.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
    return receipt
