#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check raw selection diagnostics and once-per-generation EOI publication."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_pmm_job import guarded, SIZE, MAX, PAGE, run, require, symbols
from test_x86_owner_irq_result_qemu import result_gate


def exercise(folder, base):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'result.so', folder / 'result.o')
    provider = ct.CDLL(str(folder / 'result.so'))
    record, eoi = [getattr(provider, key) for key in result_gate.EXPORTS]
    for gate in (record, eoi):
        gate.argtypes = [ct.c_uint64]*3
        gate.restype = ct.c_uint64
    result_gate.layout(symbols(folder / 'guest.elf'))
    root = PAGE+65880
    slots = base+root
    accepted = refused = diagnostics = 0

    def put(blob, offset, value):
        struct.pack_into('<Q', blob, root+offset, value)

    def call(gate, args, initial, expected, final=None):
        nonlocal accepted, refused, diagnostics
        ct.memmove(base, bytes(initial), SIZE)
        actual = gate(*args)
        data = initial if final is None else final
        require(actual == expected and ct.string_at(base, SIZE) == bytes(data),
                f'{gate.__name__} return or mapping differs for {args}')
        if (actual == 0) == (gate is eoi):
            accepted += 1
        else:
            refused += 1
            if initial != data:
                diagnostics += 1

    def deny(gate, args, blob, fields):
        error = 0 if gate is record else MAX
        for index, value in ((0, 0), (0, 1 << 30), (0, MAX), (0, slots+8), (1, 0), (1, args[1]+8)):
            wrong = list(args)
            wrong[index] = value
            call(gate, wrong, blob, error)
        for key in fields:
            for bit in (0, 32, 63):
                stale = blob.copy()
                stale[root+key+bit//8] ^= 1 << (bit%8)
                call(gate, args, stale, error)

    shared = (-33104, 136, 320, 344, 352, 360, 368, 384, 392, 1160)
    for prior in (0, 1, 2, (1 << 32)+1, 1 << 63, MAX-2):
        new = prior+1
        current = slots-16744+(prior & 1)*16400
        selected = slots-16744+(new & 1)*16400
        snapshot = bytearray(SIZE)
        for offset, value in ((-33104, new), (16, new), (80, prior), (136, new),
                              (192, prior), (320, 3), (344, 3), (352, 2), (368, prior),
                              (384, current if prior else 0), (392, current if prior else 3), (1160, prior)):
            put(snapshot, offset, value)
        args = (slots, current, selected)
        deny(record, args, snapshot, shared)
        stored = snapshot.copy()
        put(stored, 384, selected)
        put(stored, 392, selected)
        call(record, args, snapshot, selected, stored)
        call(record, args, stored, 0)
        # Preserve all raw results, including zero after a partial mutation.
        for raw in (0, MAX, selected+16):
            damaged = snapshot.copy()
            put(damaged, 384, raw)
            put(damaged, 392, raw)
            call(record, (slots, current, raw), snapshot, 0, damaged)
        incomplete, diagnostic = snapshot.copy(), stored.copy()
        put(incomplete, 16, prior)
        put(diagnostic, 16, prior)
        call(record, args, incomplete, 0, diagnostic)

        pending = stored.copy()
        for key in (80, 192):
            put(pending, key, new)
        put(pending, 352, 3)
        args = (slots, selected, 0)
        deny(eoi, args, pending, (*shared, -33088, 16, 80, 192))
        for code in (1, 9, 1 << 32, MAX):
            failed = pending.copy()
            put(failed, -33088, code)
            call(eoi, (slots, selected, code), pending, code, failed)
            call(eoi, args, failed, MAX)
        committed = pending.copy()
        put(committed, 1160, new)
        call(eoi, args, pending, 0, committed)
        call(eoi, args, committed, MAX)
    return {'accepted': accepted, 'refused': refused, 'diagnostic_updates': diagnostics, 'guest_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    result_gate.build(options.compiler, options.core, options.output)
    with guarded() as address:
        result = exercise(options.output.resolve(), address)
    (options.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
