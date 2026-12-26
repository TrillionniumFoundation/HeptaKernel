#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject changed copies of native Multiboot, discovery and reserved-range evidence."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_boot_memory_qemu import EARLY, bind, jobs, require, retired, strict_json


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
        raise ValueError('accepted changed discovery evidence')

    text = raw.decode()
    start = next(row.start() for row in driver.evidence.TRACE.finditer(text)
                 if int(row[3], 16) == names['owner_reuse_begin'])
    rows = retired.completed_rows(driver.evidence, text[start:])
    for key, fields in zip(EARLY, (
        ('RDI', 'RSI', 'RDX', 'RCX', 'R8 ', 'R9 ', 'RSP'), ('RAX', 'R14'),
        ('RDI', 'RSI', 'RDX', 'RCX', 'R8 ', 'R9 '), ('RAX',),
        ('RDI', 'RSI', 'RDX', 'RCX', 'R8 ', 'R9 '), ('RAX', 'R12'),
    ), strict=True):
        (row, block), = [(r, b) for r, b in rows if int(r[3], 16) == names[key]]
        at = start + row.end()
        for field in fields:
            changed, count = re.subn(r'\b' + field + r'=([0-9a-f]{16})',
                lambda m: field + '=%016x' % (int(m[1], 16) ^ (1 << 32)), block, count=1)
            require(count == 1, 'missing discovery argument')
            reject(snapshot, (text[:at] + changed + text[at+len(block):]).encode())
    _, image, lowmem = snapshot['dumps']
    bss = driver.read(image['file'])
    low = driver.read(lowmem['file'])
    root = names['owner_boot_root'] - names['__bss_start']
    info, = struct.unpack_from('<Q', bss, root-32)
    size, address = struct.unpack_from('<II', low, info+44)
    badmap = [address, address+4, address+12, address+20, address+size-1]
    positions = [root+n for n in (-32, -24, -16, -8, 0, 8, 16, 32, 32+size-1,
                                   3104, 3112, 3120, 3128, 3136, 3144, 3152,
                                   3168, 3176, 3184, 3192, 3200, 3208, 3216, 3224,
                                   3232, 3232+size-1, 3232+size, 3240+size, 3248+size, 3256+size, 8191)]
    positions += [names['owner_pmm_state'] - names['__bss_start']+n for n in (48, 56, 64, 72, 104)]
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp) / 'copy.bin'
        for index, original, locations in ((1, bss, positions), (2, low, [info, info+44, info+48, *badmap])):
            for offset in locations:
                data = bytearray(original)
                data[offset] ^= 64 if offset == info and index == 2 else 1
                dest.write_bytes(data)
                copy = deepcopy(snapshot)
                copy['dumps'][index]['file'] = driver.identity(dest)
                reject(copy, raw)
    for index in (0, 1, 2):
        copy = deepcopy(snapshot)
        copy['dumps'].pop(index)
        reject(copy, raw)
    return board, rejected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    path = parser.parse_args().output.resolve()
    driver, built = bind(path)
    for machine in ('pc', 'q35'):
        print(controls(path, machine, driver, built))
