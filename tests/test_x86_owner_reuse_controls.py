#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed copies of both fresh guest jobs and their stopped physical memory."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_reuse_qemu import JOB, STALE, bind, jobs, require, retired, strict_json


def controls(folder, board):
    driver, built = bind(folder)
    names = built['binding']['symbols']
    machine = strict_json((folder / board / 'machine.json').read_bytes())
    snapshot, = machine['snapshots']
    raw = driver.read(machine['hardware'])
    retired.physical(driver, built, snapshot, raw, jobs=jobs)
    rejected = 0

    def reject(sample, trace):
        nonlocal rejected
        try:
            retired.physical(driver, built, sample, trace, jobs=jobs)
        except ValueError:
            rejected += 1
            return
        raise ValueError('changed reuse evidence accepted')

    text = raw.decode()
    chain = STALE + JOB*2
    rows = list(driver.evidence.TRACE.finditer(text))[-len(chain):]
    require([int(row[3], 16) for row in rows] == [names[key] for key in chain], 'job boundaries')

    def flip(index, register):
        start = rows[index].end()
        stop = rows[index + 1].start() if index + 1 < len(rows) else len(text)
        changed, count = re.subn(r'\b' + register + r'=([0-9a-f]{16})',
                                 lambda m: register + '=%016x' % (int(m[1], 16) ^ 2**32),
                                 text[start:stop], count=1)
        require(count == 1, f'missing {register} in {chain[index]}')
        reject(snapshot, (text[:start] + changed + text[stop:]).encode())

    for index, register in enumerate(('RAX', 'RSI', 'RDX', 'RAX')):
        flip(index, register)
    for job in (0, 1):
        at = len(STALE) + job * len(JOB)
        for index, register in (
            (0, 'RSI'), (1, 'RDX'), (2, 'RAX'), (3, 'RDX'), (3, 'RCX'), (3, 'R8 '),
            (3, 'R9 '), (4, 'RAX'), (5, 'RDI'), (6, 'RSP'), (6, 'RDI'), (6, 'RSI'),
            (6, 'R15'), (7, 'RDI'), (7, 'RSI'), (8, 'RAX'), (9, 'RDX'), (9, 'RCX'),
            (10, 'RAX'), (11, 'RSP'), (12, 'RDI'), (13, 'RAX'), (14, 'RSI'),
            (15, 'RDX'), (16, 'RAX'),
        ):
            flip(at + index, register)
        start, stop = rows[at + 6].start(), rows[at + 7].start()
        reject(snapshot, (text[:start] + text[stop:]).encode())
        reject(snapshot, (text[:stop] + text[start:]).encode())
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp) / 'changed.bin'
        original = driver.read(snapshot['dumps'][1]['file'])
        for key, delta in (
            ('owner_epoch', 0), ('owner_lease_held', 0), ('owner_lease_phase', 0),
            ('owner_registration', 64), ('owner_registration', 72), ('irq_dispatch_slot', 0),
            ('task0_progress', 4), ('task1_progress', 4), ('task0_last_progress', 4),
            ('task1_last_progress', 4), ('task0_stack_top', -160), ('task1_stack_top', -160),
            ('task0_stack', 0), ('task1_stack_top', 0),
            *(('resume_frame', n) for n in range(0, 160, 8)),
        ):
            data = bytearray(original)
            data[names[key] + delta - names['__bss_start']] ^= 1
            dest.write_bytes(data)
            sample = deepcopy(snapshot)
            sample['dumps'][1]['file'] = driver.identity(dest)
            reject(sample, raw)
    return board, rejected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    for machine in ('pc', 'q35'):
        print(controls(options.output.resolve(), machine))
