#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Refuse missing, repeated and altered initial context events on both board traces."""
import argparse
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_boot_context_qemu import bind, bootstrap, require, retired, strict_json, jobs


def controls(folder, board, driver, built):
    machine = strict_json((folder / board / 'machine.json').read_bytes())
    snapshot, = machine['snapshots']
    raw = driver.read(machine['hardware'])
    retired.physical(driver, built, snapshot, raw, jobs=jobs)
    reader = driver.evidence
    cpu = reader.cpu_state(snapshot['cpu_text'])
    text = raw.decode()
    start = reader.TRACE.search(text).start()
    end = reader.EVENT.search(text, start).start()
    boot = text[start:end]
    projected = bootstrap(driver, built, raw, cpu)
    require(projected.endswith(text[end:].encode()), 'boot replay changed hardware trace')
    rows = retired.completed_rows(reader, boot)
    require(len(rows) == 7, 'boot boundary count')
    rejected = 0

    def reject(value):
        nonlocal rejected
        try:
            bootstrap(driver, built, (text[:start] + value + text[end:]).encode(), cpu)
        except ValueError:
            rejected += 1
            return
        raise ValueError('changed context evidence accepted')

    arguments = (('RDI', 'RSI', 'RDX', 'RCX', 'R8 ', 'R9 '), ('RAX',),
                 ('RDI', 'RSI', 'RDX', 'RCX', 'R8 '), ('RAX',),
                 ('RDI', 'RSI'), ('RAX',), ('RDI', 'R15'))
    for (row, block), fields in zip(rows, arguments, strict=True):
        begin, stop = row.start(), row.end()+len(block)
        reject(boot[:begin] + boot[stop:])
        reject(boot[:begin] + boot[begin:stop]*2 + boot[stop:])
        for key in (*fields, 'RIP', 'RSP', 'CR3'):
            changed, count = re.subn(r'\b' + key + r'=([0-9a-f]{16})',
                lambda m: key + '=%016x' % (int(m[1], 16) ^ (1 << 32)), block, count=1)
            require(count == 1, 'missing boot field')
            reject(boot[:row.end()] + changed + boot[stop:])
    return board, rejected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    path = parser.parse_args().output.resolve()
    driver, built = bind(path)
    for machine in ('pc', 'q35'):
        print(controls(path, machine, driver, built))
