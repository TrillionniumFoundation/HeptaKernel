#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Differential guarded host cases for IRQ and retained frame selectors."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_pmm_job import guarded, SIZE, MAX, PAGE, run, require, symbols
from test_x86_owner_frame_contract_qemu import contract


def exercise(folder, base):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'contract.so', folder / 'contract.o')
    provider = ct.CDLL(str(folder / 'contract.so'))
    irq, job = [getattr(provider, name) for name in contract.EXPORTS]
    for selector in (irq, job):
        selector.argtypes = [ct.c_uint64]*4
        selector.restype = ct.c_uint64
    names = symbols(folder / 'guest.elf')
    contract.layout(names)
    slots = base + PAGE + 65880
    table = base + PAGE - 64
    data = bytearray(SIZE)
    accepted = refused = 0

    def put(offset, value):
        struct.pack_into('<Q', data, slots-base+offset, value)

    def call(fn, args, expected=0):
        nonlocal accepted, refused
        ct.memmove(base, bytes(data), SIZE)
        value = fn(*args)
        require(value == expected and ct.string_at(base, SIZE) == bytes(data), 'selector return or mutation')
        if expected:
            accepted += 1
        else:
            refused += 1

    def exercise_row(fn, task, token, phase, argument, fields):
        raw = slots-16744+task*16400
        put(288, slots-16584)
        put(296, slots-184)
        put(320, token)
        put(344, token)
        put(352, phase)
        put(360, 0)
        args = (slots, raw, table, argument)
        call(fn, args, table + task*32)
        for index, invalid in ((0, 0), (0, MAX), (0, slots+8), (0, (1 << 30)+344),
                               (1, raw+16), (1, slots-16744+(1-task)*16400), (1, MAX),
                               (2, 0), (2, MAX), (2, table+1), (2, table+8), (2, base-8),
                               (3, 0), (3, argument ^ (1 << 32)), (3, argument+1)):
            changed = list(args)
            changed[index] = invalid
            call(fn, changed)
        for offset in (288, 296, 320, 344, 352, 360, *fields):
            for bit in (0, 32, 63):
                at = slots-base+offset+bit//8
                data[at] ^= 1 << (bit%8)
                call(fn, args)
                data[at] ^= 1 << (bit%8)

    for generation in (0, 1, 2, 3, 1 << 32, (1 << 63)+1, MAX-1):
        put(-33104, generation+1)
        put(16, generation)
        put(128, names['irq_dispatch'])
        put(136, generation)
        put(368, generation)
        exercise_row(irq, generation & 1, 3, 2, generation+1, (-33104, 16, 136, 368))
        put(128, 0)
        call(irq, (slots, slots-16744+(generation & 1)*16400, table, generation+1))
    for i, token in enumerate((5, 7)):
        exercise_row(job, i, token, token+2, token, (0, 8, 128))
    return {'accepted': accepted, 'refused': refused, 'guest_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    contract.build(options.compiler, options.core, options.output)
    with guarded() as address:
        result = exercise(options.output.resolve(), address)
    (options.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
