#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte model; numeric virtual addresses are never dereferenced."""
from __future__ import annotations
import json
import struct
import sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Mapped getrusage oracle requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import task_rusage_values_oracle as usage
import task_getrusage_values_step_oracle as retained
MASK = (1 << 64) - 1
INVALID, FAULT = (1 << 64) - 22, (1 << 64) - 14
BASE = 0x600000
MAX_BASE = (1 << 47) - 4096
SELECTORS = {0: 0, 0xffffffff: 88, 1: 176}
SEED = 0x202612202d97


def request(which, values, *, destination=None, base=BASE, version=1):
    if destination is None:
        destination = base + 256
    return struct.pack('<4Q', version, which, destination, base) + values


def expected(raw, work, page, *, control=None):
    """Return full roots in selector-before-destination order."""
    assert all(type(item) is bytes for item in (raw, work, page))
    assert control in (None, 'provider-high')
    unchanged = (raw, work, page)
    if (len(raw), len(work), len(page)) != (296, 288, 4096):
        return INVALID, *unchanged
    version, which, destination, base = struct.unpack_from('<4Q', raw)
    if version != 1:
        return INVALID, *unchanged
    offset = SELECTORS.get(which & 0xffffffff)
    if offset is None:
        return ((1 << 32) if control else INVALID), *unchanged
    try:
        projected = usage.snapshot_raw(raw[32 + offset:32 + offset + 88])
    except usage.InvalidRecord:
        return ((1 << 32) if control else INVALID), *unchanged
    staged = projected + projected
    if control:
        return 1 << 32, raw, staged, page
    if base == 0 or base % 4096 or base > MAX_BASE:
        return INVALID, raw, staged, page
    # Unbounded Python interval arithmetic is independent of HIA subtraction.
    if not (base <= destination and destination + 144 <= base + 4096):
        return FAULT, raw, staged, page
    index = destination - base
    copied = page[:index] + projected + page[index + 144:]
    assert len(copied) == 4096
    return 0, raw, staged, copied


def campaign():
    rows = []
    original = retained.campaign()
    assert original['totals']['entries'] == 211
    values = bytes.fromhex(original['rows'][0]['values_hex'])

    def add(label, raw, *, work=None, page=None, repeat=1, operation='production'):
        if work is None:
            work = bytes((i * 37 + len(rows) + 11) & 255 for i in range(288))
        if page is None:
            page = bytes((i * 53 + len(rows) + 7) & 255 for i in range(4096))
        rows.append(dict(label=label, request_hex=raw.hex(), work_hex=work.hex(),
            page_hex=page.hex(), repeat=repeat, operation=operation))

    # Keep every original selector, numerical and selected/unselected-record case.
    for row in original['rows']:
        add('retained:' + row['label'], request(row['which'], bytes.fromhex(row['values_hex'])),
            work=bytes.fromhex(row['work_hex']), repeat=row['repeat'])
    for which in SELECTORS:
        for offset in (0, 1, 7, 8, 143, 144, 255, 256, 1024, 2048, 3951, 3952):
            add(f'offset:{which}:{offset}', request(which, values, destination=BASE + offset), repeat=2)
        for destination in (0, BASE - 1, BASE + 3953, BASE + 4095, BASE + 4096,
                            MASK, 1 << 63, 1 << 47, (1 << 64) - 144, 0xffff800000000000,
                            (1 << 63) | BASE):
            add(f'destination:{which}:{destination}', request(which, values, destination=destination))
        for base in (4096, 0x400000, MAX_BASE):
            for offset in (0, 3952):
                add(f'base:{which}:{base}:{offset}', request(which, values, base=base, destination=base + offset))
        for base in (0, 1, BASE + 1, MAX_BASE + 1, 1 << 47, MASK):
            add(f'invalid-base:{which}:{base}', request(which, values, base=base, destination=base))
        for version in (0, 2, MASK):
            add(f'version:{which}:{version}', request(which, values, version=version))
        # A malformed selected record wins over an invalid numerical pointer.
        changed = bytearray(values)
        changed[SELECTORS[which]:SELECTORS[which] + 8] = bytes(8)
        add(f'provider-before-address:{which}', request(which, bytes(changed), destination=0))
    for upper in (0, 0xabcdef01):
        for lower in (2, 0xfffffffe, 0x80000000, 0x7fffffff, 0xfffffffd):
            which = (upper << 32) | lower
            add(f'selector-before-address:{which}', request(which, values, destination=0))
            add(f'selector-before-base:{which}', request(which, values, base=0, destination=0))
    full = request(0, values)
    for size in (0, 1, 31, 295, 297, 592):
        add(f'request-shape:{size}', (full * 2)[:size])
    for size in (0, 1, 143, 144, 4095, 4097, 8192):
        add(f'page-shape:{size}', full, page=bytes([0x5c]) * size)
    for which in SELECTORS:
        for destination in (BASE, BASE + 3952, 0, MASK):
            add(f'provider-high:{which}:{destination}', request(which, values, destination=destination),
                operation='provider-high')
    counts = {name: sum(row['repeat'] for row in rows if row['operation'] == name)
              for name in ('production', 'provider-high')}
    return dict(schema='heptakernel.task-getrusage-mapped-copyout-cases.v1', seed=SEED,
        rows=rows, totals=dict(cases=len(rows), entries=sum(counts.values()), by_operation=counts),
        native_entries_executed=0)


if __name__ == '__main__':
    plan = campaign()
    for row in plan['rows']:
        raw, work, page = (bytes.fromhex(row[name + '_hex']) for name in ('request', 'work', 'page'))
        control = None if row['operation'] == 'production' else row['operation']
        for unused in range(row['repeat']):
            code, same, work, changed = expected(raw, work, page, control=control)
            assert same == raw
            assert code == 0 or changed == page
            page = changed
    print(json.dumps(dict(status='PASS_PURE_DATA_ONLY', **plan['totals'], native_entries_executed=0), sort_keys=True))
