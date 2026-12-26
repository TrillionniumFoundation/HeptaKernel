#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject altered GS observations from all nine dispatches."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_irq_gs_qemu import bind, jobs, require, retired, strict_json
from test_x86_owner_quarantine_controls import changed_register


def controls(folder, board, driver, built):
    machine = strict_json((folder / board / 'machine.json').read_bytes())
    snapshot, = machine['snapshots']
    raw = driver.read(machine['hardware'])
    n = retired.physical(driver, built, snapshot, raw, jobs=jobs)
    fields = {
        'dispatch-enter': ('RDI', 'RSP'),
        'gs-check': ('RSI', 'RBP', 'RDI', 'RSP'),
        'gs-accepted': ('RAX', 'RDX', 'RSP'),
        'gs-callback': ('RAX', 'RDX', 'RSP'),
        'gs-msr': ('RAX', 'RDX', 'RSP'),
        'gs-dispatch': ('RAX', 'RDI', 'RSI', 'RSP'),
        'gs-return': ('RAX', 'RDX', 'RSP'),
        'dispatch-return': ('RAX', 'RDX', 'RSP'),
    }
    points = built['binding']['points']
    names = {points[k]: k for k in fields}
    text = raw.decode()
    rows = list(driver.evidence.TRACE.finditer(text))
    seen = dict.fromkeys(fields, 0)
    rejected = 0
    for row, following in zip(rows, rows[1:]):
        key = names.get(int(row[3], 16))
        if key is None:
            continue
        start, end = row.end(), following.start()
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
    require(all(value == n for value in seen.values()), 'missing GS observations')
    return board, rejected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    path = parser.parse_args().output.resolve()
    driver, built = bind(path)
    for board in ('pc', 'q35'):
        print(controls(path, board, driver, built))
