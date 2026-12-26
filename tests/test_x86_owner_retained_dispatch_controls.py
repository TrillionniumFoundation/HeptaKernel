#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject altered public and private register observations during retained work."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_retained_dispatch_qemu import PRIVATE, READY, bind, jobs, require, retired, strict_json
from test_x86_owner_quarantine_controls import changed_register


def controls(folder, board, driver, built):
    machine = strict_json((folder / board / 'machine.json').read_bytes())
    snapshot, = machine['snapshots']
    raw = driver.read(machine['hardware'])
    retired.physical(driver, built, snapshot, raw, jobs=jobs)
    fields = {key: ('RAX', 'RDX', 'RSP', 'RBP') for key in PRIVATE}
    fields.update({
        'hia_owner_retained_next': ('RDI', 'RSI', 'RDX', 'RCX', 'RSP'),
        'owner_reuse_prepared': ('RAX', 'RDX', 'RSP', 'RBX', 'R12'),
        'hia_owner_retained_enter': ('RDI', 'RSI', 'RDX', 'RSP'),
        'owner_reuse_accounted': ('RAX', 'RDX', 'RSP', 'RBX', 'R12'),
        'owner_reuse_job': ('RDI', 'RSI', 'RSP', 'RBP', 'RAX'),
    })
    points, symbols = built['binding']['points'], built['binding']['symbols']
    names = {points[k] if k in points else symbols[k]: k for k in fields}
    text = raw.decode()
    rows = list(driver.evidence.TRACE.finditer(text))
    seen = dict.fromkeys(fields, 0)
    rejected = 0
    for i, row in enumerate(rows):
        key = names.get(int(row[3], 16))
        if key is None:
            continue
        start = row.end()
        end = rows[i+1].start() if i+1 < len(rows) else len(text)
        body = text[start:end]
        if driver.evidence.STOPPED_TB.search(body):
            continue
        seen[key] += 1
        for field in fields[key] if seen[key] == 1 else fields[key][:1]:
            changed = text[:start] + changed_register(body, field) + text[end:]
            try:
                retired.physical(driver, built, snapshot, changed.encode(), jobs=jobs)
            except ValueError:
                rejected += 1
                continue
            raise ValueError(f'accepted changed {key} register {field}')
    require(all(count == (3 if key in READY or key == 'owner_reuse_prepared' else 2)
                for key, count in seen.items()), 'missing retained observations')
    return board, rejected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    path = parser.parse_args().output.resolve()
    driver, built = bind(path)
    for board in ('pc', 'q35'):
        print(controls(path, board, driver, built))
