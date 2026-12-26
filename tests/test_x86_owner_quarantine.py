#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise refusal tags, exact stack addresses and first-writer retention."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_pmm_job import guarded, SIZE, MAX, PAGE, run, require, symbols
from test_x86_owner_quarantine_qemu import quarantine, stack as bounds


def exercise(folder, base):
    quarantine.checked(folder / 'quarantine.o', bounds.QUARANTINE_PROVIDERS['quarantine'])
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / 'quarantine.so'
        run('ld', '-shared', '-z', 'noexecstack', '-o', path, folder / 'quarantine.o')
        provider = ct.CDLL(str(path))
    record = provider.hia_owner_refusal_record
    record.argtypes = [ct.c_uint64]*3
    record.restype = ct.c_uint64
    quarantine.layout(symbols(folder / 'guest.elf'))
    root = PAGE+65880
    slots = base+root
    accepted = refused = 0

    def put(blob, offset, value):
        struct.pack_into('<Q', blob, root+offset, value)

    def call(pointer, stack, flags, initial, tag=0):
        nonlocal accepted, refused
        ct.memmove(base, bytes(initial), SIZE)
        actual = record(pointer, stack, flags)
        expected = initial.copy()
        if tag:
            previous = struct.unpack_from('<Q', expected, root+352)[0]
            for field, value in ((352, 4), (360, previous), (1168, stack), (1176, tag)):
                put(expected, field, value)
            accepted += 1
        else:
            refused += 1
        require(actual == tag and ct.string_at(base, SIZE) == bytes(expected),
                f'refusal or mapping differs at {pointer:#x} stack {stack:#x} flags {flags:#x}')
        return expected

    for tag, delta in enumerate((33112, 16776, 376, 16744, 344), 1):
        stack = slots-delta
        for phase in (*range(11), MAX):
            initial = bytearray(b'\xa5'*SIZE)
            for offset, value in ((352, phase), (360, 0), (1168, 0), (1176, 0)):
                put(initial, offset, value)
            recorded = call(slots, stack, 0x46, initial, 0 if phase == 4 else tag)
            call(slots, stack, 0x46, recorded)
            for off in (360, 1168, 1176):
                for bit in (0, 32, 63):
                    stale = initial.copy()
                    put(stale, off, 1 << bit)
                    call(slots, stack, 2, stale)
            for wrong in (0, MAX, stack-8, stack+8, stack-16, stack+16):
                call(slots, wrong, 2, initial)
            for flags in (0, 0x202, 0x402, 0x602, MAX):
                call(slots, stack, flags, initial)
            for bad in (0, slots-8, slots+8, 1118552, (1 << 30)+344, MAX):
                call(bad, (bad-delta) & MAX, 2, initial)
    return {'accepted': accepted, 'refused': refused, 'source_tags': 5, 'guest_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='existing quarantine build')
    output = parser.parse_args().output.resolve()
    quarantine.checked(output / 'quarantine-raw.o', quarantine.RAW)
    with guarded() as address:
        result = exercise(output, address)
    print(json.dumps(result, sort_keys=True))
