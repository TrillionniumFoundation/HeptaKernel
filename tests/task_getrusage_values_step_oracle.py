#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure supplied-value oracle; no compiler, native library or task sample."""
from __future__ import annotations
import json
from pathlib import Path
import random
import struct
import sys
if not __debug__ or sys.flags.optimize:
    raise SystemExit('Getrusage value oracle requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import task_rusage_values_oracle as usage
INVALID = (1 << 64) - 22
SEED = 0x20261220
SELECTORS = {0: 0, 0xffffffff: 88, 1: 176}


def expected(which, values, work):
    assert type(which) is int and 0 <= which < (1 << 64)
    assert type(values) is bytes and type(work) is bytes
    if len(values) != 264 or len(work) != 288:
        return INVALID, values, work
    offset = SELECTORS.get(which & 0xffffffff)
    if offset is None:
        return INVALID, values, work
    try:
        result = usage.snapshot_raw(values[offset:offset + 88])
    except usage.InvalidRecord:
        return INVALID, values, work
    assert len(result) == 144
    return 0, values, result + result


def campaign():
    rng = random.Random(SEED)
    rows = []
    records = [usage.Values(page, utime_ns=i * 1000000999, stime_ns=i * 2000001234,
        maxrss_pages=i * 17, minflt=i * 3, majflt=i * 5, inblock=i * 7,
        oublock=i * 11, nvcsw=i * 13, nivcsw=i * 19).bytes()
        for i, page in ((1, 12), (2, 16), (3, 10))]
    values = b''.join(records)

    def add(label, which, data=values, work=None, repeat=1):
        if work is None:
            work = bytes((i * 37 + len(rows)) & 255 for i in range(288))
        series = []
        current = work
        for unused in range(repeat):
            status, same, after = expected(which, data, current)
            assert same == data
            series.append(dict(status=status, work_before_hex=current.hex(), work_after_hex=after.hex()))
            current = after
        rows.append(dict(index=len(rows), label=label, which=which, values_hex=data.hex(),
            work_hex=work.hex(), repeat=repeat, expected=series))

    for upper in (0, 1, 0x7fffffff, 0x80000000, 0xffffffff):
        for lower in (0, 0xffffffff, 1):
            add(f'select:{upper:08x}:{lower:08x}', (upper << 32) | lower, repeat=2)
        for lower in (2, 0xfffffffe, 0x80000000, 0x7fffffff, 0xfffffffd):
            add(f'refuse-selector:{upper:08x}:{lower:08x}', (upper << 32) | lower)
    for which, selected in SELECTORS.items():
        for record_index in range(3):
            for word, bad in ((0, 0), (0, 2), (0, usage.MASK), (1, 0), (1, 9), (1, 64), (1, usage.MASK)):
                altered = bytearray(values)
                struct.pack_into('<Q', altered, 88 * record_index + 8 * word, bad)
                add(f'corrupt-record:{which}:{record_index}:{word}:{bad}', which, bytes(altered))
        for bits in (0, 1, 999, 1000, 999999999, 1000000000, usage.MASK,
                     usage.MASK - 999, (1 << 63) - 1, 1 << 63):
            changed = bytearray(values)
            raw = usage.Values(12, **dict.fromkeys(usage.VALUE_FIELDS, bits)).bytes()
            changed[selected:selected + 88] = raw
            add(f'full-width:{which}:{bits}', which, bytes(changed))
    for i in range(48):
        data = b''.join(usage.Values(rng.choice((10, 12, 16, 63)),
            **{name: rng.getrandbits(64) for name in usage.VALUE_FIELDS}).bytes() for unused in range(3))
        low = rng.choice(tuple(SELECTORS))
        add(f'random:{i}', (rng.getrandbits(32) << 32) | low, data)
    for size in (0, 1, 87, 88, 176, 263, 265, 528):
        add(f'bad-values-shape:{size}', 0, (values * 3)[:size])
    for size in (0, 1, 143, 144, 287, 289, 576):
        add(f'bad-work-shape:{size}', 1, work=bytes([0xa5]) * size)
    totals = dict(cases=len(rows), entries=sum(r['repeat'] for r in rows),
        successes=sum(v['status'] == 0 for r in rows for v in r['expected']),
        refusals=sum(v['status'] != 0 for r in rows for v in r['expected']))
    assert totals['successes'] + totals['refusals'] == totals['entries']
    for which, index in ((0, 0), (0xffffffff, 1), (1, 2)):
        code, unused, result = expected(which, values, bytes([0xa5]) * 288)
        assert code == 0 and result[:144] == usage.snapshot_raw(records[index])
    assert expected(0xfffffffe, values, bytes([0xa5]) * 288)[2] == bytes([0xa5]) * 288
    return dict(schema='heptakernel.task-getrusage-values-campaign.v1', seed=SEED,
        rows=rows, totals=totals, native_entries_executed=0)


if __name__ == '__main__':
    plan = campaign()
    print(json.dumps(dict(status='PASS_PURE_DATA_ONLY', **plan['totals'], native_entries_executed=0), sort_keys=True))
