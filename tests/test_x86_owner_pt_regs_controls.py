#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed copies of register images, PMM replies and native call evidence."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_pt_regs_qemu import PAIR, bind, jobs, require, retired, strict_json


def controls(folder, board, driver, built):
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
        raise ValueError('accepted changed register evidence')

    text = raw.decode()
    start = next(row.start() for row in driver.evidence.TRACE.finditer(text)
                 if int(row[3], 16) == names['owner_reuse_begin'])
    rows = retired.completed_rows(driver.evidence, text[start:])
    allocator = ('RDI', 'RSI', 'RDX', 'RCX', 'R8 ', 'R9 ')
    result = ('RAX', 'R12', 'R14', 'RSP')
    fields = (allocator, result, allocator, result, allocator[:4], result, allocator[:3], result,
              allocator, result, allocator[:3], result)
    begins = [i+1 for i, (row, _) in enumerate(rows) if int(row[3], 16) == names['owner_pmm_copied']]
    require(len(begins) == 2, 'job count')
    for index in begins:
        actual = rows[index:index+len(PAIR)]
        for key, keys, (row, block) in zip(PAIR, fields, actual, strict=True):
            require(int(row[3], 16) == names[key], 'register evidence order')
            at = start + row.end()
            for field in keys:
                changed, count = re.subn(r'\b' + field + r'=([0-9a-f]{16})',
                    lambda m: field + '=%016x' % (int(m[1], 16) ^ (1 << 32)), block, count=1)
                require(count == 1, 'missing PMM or register argument')
                reject(snapshot, (text[:at] + changed + text[at+len(block):]).encode())
    bss = driver.read(snapshot['dumps'][1]['file'])
    positions = [(names['owner_regs_alloc'] + n) for n in range(0, 432, 8)]
    positions += [names['owner_pmm_state'] + n for n in (48, 56, 64, 72, 104, 160)]
    for name in ('owner_pmm_reserved', 'owner_pmm_work', 'owner_regs_page'):
        positions.extend(names[name]+n for n in (0, 175, 4095))
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp) / 'copy.bin'
        for address in positions:
            data = bytearray(bss)
            data[address - names['__bss_start']] ^= 1
            dest.write_bytes(data)
            copy = deepcopy(snapshot)
            copy['dumps'][1]['file'] = driver.identity(dest)
            reject(copy, raw)
    return board, rejected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    path = parser.parse_args().output.resolve()
    driver, built = bind(path)
    for machine in ('pc', 'q35'):
        print(controls(path, machine, driver, built))
