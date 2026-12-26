#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed copies of IRQ and job contract returns, arguments and linked records evidence."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_frame_contract_qemu import bind, jobs, require, retired, strict_json


def controls(folder, board, driver, built):
    names = built['binding']['symbols']
    machine = strict_json((folder / board / 'machine.json').read_bytes())
    snapshot, = machine['snapshots']
    raw = driver.read(machine['hardware'])
    retired.physical(driver, built, snapshot, raw, jobs=jobs)
    actual = driver.read(snapshot['dumps'][1]['file'])
    pos = names['interrupt_count'] - names['__bss_start']
    n = int.from_bytes(actual[pos:pos+8], 'little')
    rejected = 0

    def reject(sample, trace):
        nonlocal rejected
        try:
            retired.physical(driver, built, sample, trace, jobs=jobs)
        except ValueError:
            rejected += 1
            return
        raise ValueError('accepted changed frame selection evidence')

    text = raw.decode()
    before = ('RDI', 'RSI', 'RDX', 'RCX', 'RSP', 'RBP')
    after = ('RAX', 'RSP', 'R12', 'R13')
    keys = {names[key]: (fields, count) for key, fields, count in (
        ('hia_owner_irq_contract', before, n), ('owner_irq_contract_selected', after, n),
        ('hia_owner_job_contract', before, 2), ('owner_job_contract_selected', after, 2))}
    rows = list(driver.evidence.TRACE.finditer(text))
    seen = {ip: 0 for ip in keys}
    for row, following in zip(rows, rows[1:]):
        ip = int(row[3], 16)
        if ip not in keys:
            continue
        at = row.end()
        block = text[at:following.start()]
        if driver.evidence.STOPPED_TB.search(block):
            continue
        seen[ip] += 1
        for field in keys[ip][0]:
            changed, count = re.subn(r'\b' + field + r'=([0-9a-f]{16})',
                lambda hit: field + '=%016x' % (int(hit[1], 16) ^ (1 << 32)), block, count=1)
            require(count == 1, 'missing frame selection argument')
            reject(snapshot, (text[:at] + changed + text[following.start():]).encode())
    require(all(seen[ip] == expected for ip, (_, expected) in keys.items()), 'contract call inventory')
    image = driver.read(snapshot['dumps'][0]['file'])
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp) / 'copy.bin'
        for delta in range(0, 64, 8):
            data = bytearray(image)
            data[names['owner_frame_contracts'] - names['__kernel_start'] + delta] ^= 1
            dest.write_bytes(data)
            copy = deepcopy(snapshot)
            copy['dumps'][0]['file'] = driver.identity(dest)
            reject(copy, raw)
    return board, rejected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    path = parser.parse_args().output.resolve()
    driver, built = bind(path)
    for machine in ('pc', 'q35'):
        print(controls(path, machine, driver, built))
