#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise HIA readiness on guarded mappings without executing privileged instructions."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_pmm_job import guarded, SIZE, MAX, PAGE, run, require, symbols
from test_x86_owner_retained_dispatch_qemu import retained, stack


def exercise(folder, base):
    retained.checked(folder / 'dispatch-raw.o', retained.RAW)
    retained.checked(folder / 'dispatch.o', stack.RETAINED_PROVIDERS['dispatch'])
    retained.layout(symbols(folder / 'guest.elf'))
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / 'dispatch.so'
        run('ld', '-shared', '-z', 'noexecstack', '-o', path, folder / 'dispatch.o')
        provider = ct.CDLL(str(path))
    ready = provider.hia_owner_retained_ready
    ready.argtypes = [ct.c_uint64]*4
    ready.restype = ct.c_uint64
    root = PAGE+65880
    slots = base+root
    accepted = refused = 0

    def check(pointer, epoch, flags, gs, image, expected=0):
        nonlocal accepted, refused
        original = bytes(image)
        ct.memmove(base, original, SIZE)
        result = ready(pointer, epoch, flags, gs)
        require(result == expected and ct.string_at(base, SIZE) == original, 'readiness or mapping differs')
        if expected:
            accepted += 1
        else:
            refused += 1

    for free in (4, 6, 8):
        image = bytearray(b'\xa5'*SIZE)
        stage = 2*(free-4)
        fields = {0: 0, 8: 0, 64: 1, 72: 1, 128: 0, 320: free, 344: 0, 352: free+2, 360: 0,
                  568: stage, 728: stage, 1088: stage, 1168: 0, 1176: 0}
        for offset, value in fields.items():
            struct.pack_into('<Q', image, root+offset, value)
        for flags in (2, 0x46, 0x82, 0x893):
            check(slots, free, flags, slots+128, image, free)
        for flags in (0, 0x200, 0x202, 0x402, 0x602, MAX):
            check(slots, free, flags, slots+128, image)
        for bad in (0, 1, 2, 3, 5, 7, 9, 10, MAX):
            check(slots, bad, 2, slots+128, image)
        for bit in range(64):
            mask = 1 << bit
            check(slots ^ mask, free, 2, slots+128, image)
            check(slots, free, 2, (slots+128) ^ mask, image)
            check(slots, free ^ mask, 2, slots+128, image)
            for offset, value in fields.items():
                changed = image.copy()
                struct.pack_into('<Q', changed, root+offset, value ^ mask)
                check(slots, free, 2, slots+128, changed)
    return {'accepted': accepted, 'refused': refused, 'guest_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='existing retained build')
    output = parser.parse_args().output.resolve()
    with guarded() as address:
        result = exercise(output, address)
    print(json.dumps(result, sort_keys=True))
