#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Change actual IRQ admission, capture, post-EOI and closure records in memory."""
import argparse
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_lease_transition_qemu import bind, jobs, require, retired, strict_json


def controls(folder, board):
    driver, built = bind(folder)
    names = built['binding']['symbols']
    machine = strict_json((folder / board / 'machine.json').read_bytes())
    snapshot, = machine['snapshots']
    raw = driver.read(machine['hardware'])
    count = retired.physical(driver, built, snapshot, raw, jobs=jobs)
    text = raw.decode()
    rows = list(driver.evidence.TRACE.finditer(text))
    rejected = 0

    def reject(trace):
        nonlocal rejected
        try:
            retired.physical(driver, built, snapshot, trace.encode(), jobs=jobs)
        except ValueError:
            rejected += 1
            return
        raise ValueError('changed transition evidence accepted')

    def alter(key, registers, expected, samples):
        matches = [i for i, row in enumerate(rows) if int(row[3], 16) == names[key]]
        require(len(matches) == expected, 'trace inventory: ' + key)
        for n in samples:
            index = matches[n]
            start = rows[index].end()
            end = rows[index + 1].start() if index + 1 < len(rows) else len(text)
            for field in registers:
                changed, occurrences = re.subn(r'\b' + field + r'=([0-9a-f]{16})',
                    lambda m: field + '=%016x' % (int(m[1], 16) ^ 2**32), text[start:end], count=1)
                require(occurrences == 1, 'missing register: ' + field)
                reject(text[:start] + changed + text[end:])
            reject(text[:rows[index].start()] + text[end:])

    for key, fields in (
        ('hia_owner_irq_route', ('RDI', 'RSI', 'RSP')), ('owner_irq_routed', ('RAX', 'R12')),
        ('hia_owner_irq_enter', ('RDI', 'RSI', 'RDX')), ('owner_irq_entered', ('RAX', 'RSP')),
        ('hia_owner_capture_commit', ('RDI', 'RSI')), ('owner_capture_committed', ('RAX',)),
        ('hia_owner_irq_return', ('RDI', 'RSI', 'RDX', 'RCX')), ('owner_irq_returned', ('RAX', 'R13')),
    ):
        alter(key, fields, count, (0, 1, -1))
    alter('hia_owner_release_close', ('RDI', 'RSI', 'RDX', 'RSP'), 3, (0, 1, 2))
    alter('owner_terminal_closed', ('RAX',), 1, (0,))
    alter('owner_reuse_closed', ('RAX',), 2, (0, 1))
    return board, rejected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    for machine in ('pc', 'q35'):
        print(controls(options.output.resolve(), machine))
