#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed copies of IDT setup, activation and GS publication evidence."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_idt_publish_qemu import SETUP, bind, jobs, require, retired, strict_json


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
        raise ValueError('accepted changed IDT evidence')

    text = raw.decode()
    start = driver.evidence.TRACE.search(text).start()
    end = next(row.start() for row in driver.evidence.TRACE.finditer(text)
               if int(row[3], 16) == names['hia_owner_boot_prepare'])
    rows = retired.completed_rows(driver.evidence, text[start:end])
    args = ('RDI', 'RSI', 'RDX', 'RCX', 'R8 ', 'R9 ')
    result = ('RAX', 'R12')
    fields = (args, result, args, result, args[:4], result, args[:1], result, args[:3], result)
    for key, keys, (row, block) in zip(SETUP, fields, rows, strict=True):
        require(int(row[3], 16) == names[key], 'unexpected IDT setup row')
        at = start + row.end()
        for field in (*keys, 'RSP', 'RFL', 'GS', 'IDT', 'LIMIT'):
            if field == 'GS':
                pattern = r'^(GS\s*=[0-9a-f]+\s+)([0-9a-f]+)'
            elif field == 'IDT':
                pattern = r'^(IDT\s*=\s*)([0-9a-f]+)'
            elif field == 'LIMIT':
                pattern = r'^(IDT\s*=\s*[0-9a-f]+\s+)([0-9a-f]+)'
            else:
                pattern = r'\b(' + field + r'=)([0-9a-f]+)'
            bit = 9 if field == 'RFL' else (0 if field == 'LIMIT' else 32)
            changed, count = re.subn(pattern, lambda m: m[1] +
                f'{int(m[2], 16) ^ (1 << bit):0{len(m[2])}x}', block, count=1, flags=re.M)
            require(count == 1, 'missing setup field ' + field)
            reject(snapshot, (text[:at] + changed + text[at+len(block):]).encode())
    bss = driver.read(snapshot['dumps'][1]['file'])
    positions = [names['idt']+n for n in (0, 95, 96, 98, 100, 101, 102, 104, 108, 111,
                                          1296, 1298, 1300, 1301, 1302, 1304, 1308, 1311, 4095)]
    positions += [names['owner_irq_reply']+n for n in (0, 8, 16, 24, 32, 34, 40, 47)]
    positions += [names['saved_gs_base'], names['irq_dispatch_slot']]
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
