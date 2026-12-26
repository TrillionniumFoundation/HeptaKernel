#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject PMM ABI, physical page, release and stopped-block changes on saved guest data."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_pmm_job_qemu import WORK, bind, jobs, require, retired, strict_json


def check_board(folder, board, driver, built):
    names = built['binding']['symbols']
    machine = strict_json((folder / board / 'machine.json').read_bytes())
    snapshot, = machine['snapshots']
    raw = driver.read(machine['hardware'])
    retired.physical(driver, built, snapshot, raw, jobs=jobs)
    text = raw.decode()
    rows = list(driver.evidence.TRACE.finditer(text))
    rejected = 0

    def reject(sample, trace):
        nonlocal rejected
        try:
            retired.physical(driver, built, sample, trace, jobs=jobs)
        except ValueError:
            rejected += 1
            return
        raise ValueError('changed PMM evidence accepted')

    split = next(row.start() for row in rows if int(row[3], 16) == names['owner_reuse_begin'])
    tail = text[split:]
    observed = retired.completed_rows(driver.evidence, tail)
    targets = {names[key] for key in WORK}
    subset = [(row, block) for row, block in observed if int(row[3], 16) in targets]
    require([int(row[3], 16) for row, _ in subset] == [names[key] for key in WORK]*2, 'PMM trace inventory')
    fields = ('RSI', 'RAX', 'RDI', 'RAX', 'RCX', 'RAX', 'RDX', 'RAX', 'R8 ', 'RAX', 'RDX', 'RAX')
    for (row, block), register in zip(subset, fields*2, strict=True):
        def changed(match):
            return register + '=%016x' % (int(match[1], 16) ^ (1 << 32))

        updated, count = re.subn(r'\b' + register + r'=([0-9a-f]{16})', changed, block, count=1)
        require(count == 1, 'missing register')
        at = split + row.end()
        reject(snapshot, (text[:at] + updated + text[at+len(block):]).encode())

    # Add an exact, unexecuted translation block before the real call.
    # Only the identical retry may contribute to the expected call count.
    row, block = subset[0]
    at = split + row.start()
    marker = f'Stopped execution of TB chain before {row[0].split()[2]} [{row[3]}] {row[6]}\n'
    prefix = row[0] + block
    inserted = text[:at] + prefix + marker + text[at:]
    retired.physical(driver, built, snapshot, inserted.encode(), jobs=jobs)
    for bad in (
        prefix,
        prefix + marker.replace(row[3], '0000000000000000'),
        prefix + marker.replace(row[6], 'different'),
        prefix + marker.replace(row[0].split()[2], '0x123'),
        prefix + marker + marker,
        prefix.replace('Trace 0:', 'Trace 1:') + marker,
        re.sub(r'\bRSI=[0-9a-f]{16}', 'RSI=0000000000000001', prefix, count=1) + marker,
        prefix + marker + 'Servicing hardware INT=0x51\n',
    ):
        reject(snapshot, (text[:at] + bad + text[at:]).encode())
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / 'copy.bin'
        initial = driver.read(snapshot['dumps'][1]['file'])
        locations = [names['owner_pmm_state'] + d for d in range(0, 248, 8)]
        for page in ('owner_pmm_reserved', 'owner_pmm_work'):
            locations.extend(names[page] + d for d in (0, 120, 160, 4095))
        for address in locations:
            data = bytearray(initial)
            data[address - names['__bss_start']] ^= 1
            path.write_bytes(data)
            sample = deepcopy(snapshot)
            sample['dumps'][1]['file'] = driver.identity(path)
            reject(sample, raw)
    return board, rejected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    path = parser.parse_args().output.resolve()
    driver, built = bind(path)
    for machine in ('pc', 'q35'):
        print(check_board(path, machine, driver, built))
