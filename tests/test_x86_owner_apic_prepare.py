#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guarded host validation of BSP APIC eligibility and saved hardware words."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_pmm_job import guarded, SIZE, MAX, PAGE, run, require, symbols
from test_x86_owner_apic_prepare_qemu import apic


def exercise(folder, base):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'apic.so', folder / 'apic.o')
    save = ct.CDLL(str(folder / 'apic.so')).hia_owner_apic_save
    save.argtypes, save.restype = [ct.c_uint64]*6, ct.c_uint64
    apic.layout(symbols(folder / 'guest.elf'))
    state = base + PAGE
    before = bytearray(b'\x5a' * SIZE)
    for offset in (0, 32, 40, 48):
        struct.pack_into('<Q', before, PAGE+offset, 0)
    accepted = refused = 0

    def call(args, initial, outcome=0, final=None):
        nonlocal accepted, refused
        ct.memmove(base, bytes(initial), SIZE)
        status = save(*args)
        expected = initial if final is None else final
        require(status == outcome and ct.string_at(base, SIZE) == bytes(expected), 'APIC state or return')
        if status:
            accepted += 1
        else:
            refused += 1

    msr = 0xfee00900
    examples = (
        (0x1ff, 0, 0xb8, 0x8e, 0x10000, 0, 0x10),
        (0xff, 0x80, 0, 0, 0x10051, 3, 0x30),
        (0x1ff, 0xff, 0xff, 0xff, 0x300ff, 0xb, 0xff),
    )
    for svr, tpr, master, slave, lvt, div, gate in examples:
        args = (state, 0x46, msr, svr | (tpr << 32), master | (slave << 8) | (lvt << 32), div | (gate << 32))
        after = before.copy()
        struct.pack_into('<Q', after, PAGE, msr)
        struct.pack_into('<IIBB2xIIB3x', after, PAGE+32, svr, tpr, master, slave, lvt, div, gate)
        call(args, before, msr, after)
        call(args, after)
        for index, value in ((0, 0), (0, MAX), (0, 1 << 30), (0, state+8), (0, 1 << 20),
                             (1, 0), (1, 0x202), (1, 0x402), (4, args[4] ^ (1 << 48))):
            invalid = list(args)
            invalid[index] = value
            call(invalid, before)
        for index, bits in ((2, range(64)), (4, range(16, 32)), (5, range(40, 64))):
            for bit in bits:
                invalid = list(args)
                invalid[index] ^= 1 << bit
                call(invalid, before)
        for offset in (0, 32, 40, 48):
            for bit in (0, 32, 63):
                damaged = before.copy()
                damaged[PAGE+offset+bit//8] ^= 1 << (bit%8)
                call(args, damaged)
    return {'accepted': accepted, 'refused': refused, 'guest_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    apic.build(options.compiler, options.core, options.output)
    with guarded() as address:
        result = exercise(options.output.resolve(), address)
    (options.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
