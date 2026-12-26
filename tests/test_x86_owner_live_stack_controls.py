#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed copies of temporary stack transitions, flags and scrub evidence."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_live_stack_qemu import SWITCH, bind, jobs, require, retired, strict_json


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
        raise ValueError('accepted changed temporary stack evidence')

    text = raw.decode()
    start = next(row.start() for row in driver.evidence.TRACE.finditer(text)
                 if int(row[3], 16) == names['owner_reuse_begin'])
    rows = retired.completed_rows(driver.evidence, text[start:])
    saved = ('RSP', 'RBP', 'RFL')
    args = ('RDI', 'RSI', 'RDX', 'RCX')
    result = ('RAX', *saved)
    fields = ((*args, 'R8 ', 'RSP', 'RFL'), ('RAX', 'RSP', 'RFL'), (*args, *saved), result,
              (*args, 'R8 ', 'R9 ', *saved), result)
    begins = [i+1 for i, (row, _) in enumerate(rows) if int(row[3], 16) == names['owner_regs_built']]
    require(len(begins) == 2, 'job count')
    for index in begins:
        actual = rows[index:index+len(SWITCH)]
        for key, keys, (row, block) in zip(SWITCH, fields, actual, strict=True):
            require(int(row[3], 16) == names[key], 'temporary call order')
            at = start + row.end()
            for field in keys:
                size = 8 if field == 'RFL' else 16
                bit = 9 if field in ('RCX', 'RFL') else 32
                changed, count = re.subn(r'\b' + field + r'=([0-9a-f]{' + str(size) + r'})',
                    lambda m: f'{field}={int(m[1], 16) ^ (1 << bit):0{size}x}', block, count=1)
                require(count == 1, 'missing stack argument or flags')
                reject(snapshot, (text[:at] + changed + text[at+len(block):]).encode())
    bss = driver.read(snapshot['dumps'][1]['file'])
    positions = [names['owner_live_phase'], names['owner_live_log'], names['owner_live_log']+8]
    positions += [names['owner_regs_page']+n for n in (0, 175, 176, 184, 240, 248, 255, 256, 2048, 4088, 4095)]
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
