#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject fabricated public/private register traces in the composed IRQ driver."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_irq_dispatch_qemu import bind, jobs, require, retired, strict_json, SITES, SHARED
from test_x86_owner_quarantine_controls import changed_register


def controls(folder, board, driver, built):
    machine = strict_json((folder / board / 'machine.json').read_bytes())
    snapshot, = machine['snapshots']
    raw = driver.read(machine['hardware'])
    n = retired.physical(driver, built, snapshot, raw, jobs=jobs)
    points = built['binding']['points']
    text = raw.decode()
    rejected = 0

    def reject(sample):
        nonlocal rejected
        try:
            retired.physical(driver, built, snapshot, sample.encode(), jobs=jobs)
        except ValueError:
            rejected += 1
            return
        raise ValueError('accepted fabricated private result')

    fields = {'dispatch-enter': ('RDI', 'RSI', 'RDX', 'RCX', 'RSP'),
              'dispatch-return': ('RAX', 'RDX', 'RBP', 'RSP')}
    for role in SITES:
        fields[role+'-result'] = ('RAX', 'RDX')
        if role not in SHARED:
            fields[role+'-call'] = ('RAX', 'RSI')
    names = {points[k]: k for k in fields}
    rows = list(driver.evidence.TRACE.finditer(text))
    seen = dict.fromkeys(fields, 0)
    for row, following in zip(rows, rows[1:]):
        key = names.get(int(row[3], 16))
        if key is None:
            continue
        start, end = row.end(), following.start()
        body = text[start:end]
        if driver.evidence.STOPPED_TB.search(body):
            continue
        seen[key] += 1
        for field in fields[key]:
            reject(text[:start] + changed_register(body, field) + text[end:])
        if key == 'complete-result':
            # An observed instruction may neither disappear nor count twice.
            reject(text[:row.start()] + text[end:])
            reject(text[:end] + text[row.start():])
    for key, count in seen.items():
        expected = 1 if key.startswith('acquire-') else n-1 if key.startswith('observe-') else n
        require(count == expected, 'private control count at ' + key)
    return board, rejected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    path = parser.parse_args().output.resolve()
    driver, built = bind(path)
    for machine in ('pc', 'q35'):
        print(controls(path, machine, driver, built))
