#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise all three native discovery exports against independent Multiboot fixtures."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import build_x86_owner_boot_memory as discovery
from build_x86_owner_boot_memory import require, run, symbols

LOW = 1 << 20
CEILING = 1 << 22
BOOT, MAP = 0x9500, 0xa000


def call(gate, triples, result, expected):
    arrays = [ct.create_string_buffer(b'\x91'*32 + bytes(data) + b'\x8d'*32)
              for data, _ in triples]
    args = [arg for buf, (_, n) in zip(arrays, triples, strict=True) for arg in (ct.addressof(buf)+32, n)]
    actual = gate(*args)
    require(actual == result, f'{gate.__name__} returned {actual} instead of {result}')
    for target, array in zip(expected, arrays, strict=True):
        require(array.raw == b'\x91'*32 + bytes(target) + b'\x8d'*32 + b'\0',
                f'{gate.__name__} complete memory differs')


def exercise(folder):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'maps.so',
        *(folder / (key + '.o') for key in discovery.CORE))
    library = ct.CDLL(str(folder / 'maps.so'))
    prepare, decode, init = [getattr(library, name) for _, name, _ in discovery.CORE.values()]
    for gate in (prepare, decode, init):
        gate.argtypes = [ct.c_uint64] * 6
        gate.restype = ct.c_uint32
    names = symbols(folder / 'guest.elf')
    discovery.layout(names)
    page = names['owner_pmm_work']
    after = page + 4096
    bounds = struct.pack('<4Q', BOOT, page, after, names['owner_boot_end'])
    empty = bytes(8192)
    accepted = refused = 0

    def fixture(records):
        memory = bytearray(LOW)
        raw = b''.join(struct.pack('<IQQI', 20, *row) for row in records)
        struct.pack_into('<I', memory, BOOT, 0x48)
        struct.pack_into('<II', memory, BOOT+44, len(raw), MAP)
        memory[MAP:MAP+len(raw)] = raw
        return memory, raw

    def pipeline(records, usable):
        nonlocal accepted, refused
        memory, raw = fixture(records)
        size = len(raw)
        header = struct.pack('<4Q', 1, 1, size, 0)
        spec = struct.pack('<8Q', 1, 1, 0, CEILING, len(records), 2, 0, 0)
        reservations = struct.pack('<4Q', 0, page, after, CEILING-after)
        wanted = bytearray(empty)
        wanted[:32+size] = header + raw
        wanted[3168:3232] = spec
        wanted[3232+size:3264+size] = reservations
        call(prepare, ((memory, LOW), (bounds, 32), (empty, 8192)), size, (memory, bounds, wanted))
        decoded = b''.join(struct.pack('<QQII', *row, 1) for row in records)
        request = header + raw
        call(decode, ((request, size+32), (bytes(24), 24), (bytes(size), size)), 0,
             (request, struct.pack('<3Q', 0, size, len(records)), decoded))
        request = spec + decoded + reservations
        state = struct.pack('<13QB', 3544385890552728392, 1, 1, 40, 105, 3552580688320940353,
                            1, page, 0, 1, 0, 0, 0, 0)
        status = 0 if usable else 4
        reply = struct.pack('<4Q', 0, 105, 1, 1) if usable else struct.pack('<4Q', 4, 0, 0, 0)
        call(init, ((request, len(request)), (bytes(32), 32), (bytes(105), 105)), status,
             (request, reply, state if usable else bytes(105)))
        accepted += 2 + int(usable)
        refused += int(not usable)

    full = (0, CEILING, 1)
    pipeline([full], True)
    pipeline([(0, page, 2), (page, 4096, 1), (after, CEILING-after, 2)], True)
    pipeline([full, *((0x600000+i*4096, 4096, 2) for i in range(127))], True)
    pipeline([(0, page, 1), (after, CEILING-after, 1)], False)
    pipeline([full, (page+128, 1, 2)], False)
    pipeline([(page, 4095, 1)], False)
    pipeline([(page, 4096, 2)], False)

    memory, _ = fixture([full, (0x800000, 4096, 2)])

    def reject(low=memory, meta=bounds, work=empty, lengths=(LOW, 32, 8192)):
        nonlocal refused
        triple = low, meta, work
        call(prepare, tuple(zip(triple, lengths, strict=True)), 0, triple)
        refused += 1

    for offset, value in (
        (BOOT, 8), (BOOT+20, 1), (BOOT+44, 0), (BOOT+44, 23), (BOOT+44, 47), (BOOT+44, 3073),
        (BOOT+48, 0), (BOOT+48, BOOT), (BOOT+48, LOW-47), (BOOT+48, 0xffffffff),
        (MAP, 19), (MAP, 24), (MAP+24, 21), (MAP+24, 0xffffffff),
    ):
        bad = memory.copy()
        struct.pack_into('<I', bad, offset, value)
        reject(low=bad)
    for offset, value in (
        (0, 0), (0, LOW-115), (0, LOW+(1 << 32)), (8, 0), (8, page+1),
        (8, LOW), (8, CEILING), (16, page), (16, after+4096), (24, after), (24, CEILING),
    ):
        bad = bytearray(bounds)
        struct.pack_into('<Q', bad, offset, value)
        reject(meta=bad)
    for index in (0, 31, 32, 3104, 3128, 3168, 3232, 8191):
        bad = bytearray(empty)
        bad[index] = 1
        reject(work=bad)
    for lengths in ((LOW-1, 32, 8192), (LOW, 31, 8192), (LOW, 32, 8191)):
        reject(lengths=lengths)
    return {'accepted': accepted, 'refused': refused, 'guest_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    discovery.build(options.compiler, options.core, options.output)
    result = exercise(options.output.resolve())
    (options.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
