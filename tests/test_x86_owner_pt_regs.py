#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native two-page register conversion with guard pages and real allocator calls."""
import argparse
import ctypes as ct
import json
import mmap
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_pmm_job import guarded, SIZE, MAX, PAGE, run, require, symbols
from test_x86_owner_pt_regs_qemu import registers, pt_regs


def exercise(folder, base):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'regs.so', folder / 'regs.o', folder / 'allocator.o')
    provider = ct.CDLL(str(folder / 'regs.so'))
    build, consume, finish = [getattr(provider, key) for key in registers.EXPORTS]
    allocator = provider.hia_owner_pmm_page
    for gate, count in ((build, 4), (consume, 3), (finish, 3), (allocator, 6)):
        gate.argtypes = [ct.c_uint64] * count
        gate.restype = ct.c_uint32 if gate is allocator else ct.c_uint64
    names = symbols(folder / 'guest.elf')
    registers.layout(names)
    # Place the end of the second page directly against the upper memory guard.
    root = SIZE - (names['owner_pmm_end'] - names['owner_pmm_state'])
    state, first, second = base+root, SIZE-2*PAGE, SIZE-PAGE
    primary, secondary = base+first, base+second
    require((state+7440, state+11536) == (primary, secondary), 'test pool geometry')
    protect = ct.CDLL(None).mprotect
    protect.argtypes = [ct.c_void_p, ct.c_size_t, ct.c_int]
    success = refused = partial = 0

    def put(blob, offset, *words):
        struct.pack_into(f'<{len(words)}Q', blob, offset, *words)

    def call(gate, args, before, result=0, after=None):
        nonlocal success, refused, partial
        ct.memmove(base, bytes(before), SIZE)
        if gate is finish:
            require(protect(secondary, PAGE, 0) == 0, 'guard release')
        try:
            actual = gate(*args)
        finally:
            if gate is finish:
                require(protect(secondary, PAGE, mmap.PROT_READ | mmap.PROT_WRITE) == 0, 'restore guard')
        expected = before if after is None else after
        require(actual == result and ct.string_at(base, SIZE) == bytes(expected),
                f'{gate.__name__} return or complete mapping differs for {args}')
        if (actual == 0) == (gate is allocator):
            success += 1
        else:
            refused += 1
            if expected != before and gate is not allocator:
                partial += 1

    def alloc(blob, op, page, location, count, bitmap, status=0):
        request = struct.pack('<4Q', op, page if op else 1, 0, 0)
        data = ct.create_string_buffer(request)
        args = ct.addressof(data), 32, state+location, 24, state, 105
        expected = blob.copy()
        put(expected, root+72, count)
        put(expected, root+104, bitmap)
        put(expected, root+location, status, 0 if status else page, MAX if status else 0)
        call(allocator, args, blob, status, expected)
        require(data.raw == request + b'\0', 'request changed')
        return expected

    def mutations(gate, args, data, extra, changes):
        fields = (-88, -64, -56, *range(0, 136, 8), 160, *range(248, 296, 8),
                  320, first-root+168, *extra)
        for field in fields:
            for bit in (0, 32, 63):
                damaged = data.copy()
                damaged[root+field+bit//8] ^= 1 << (bit%8)
                call(gate, args, damaged)
        for index, value in ((0, 0), (0, MAX), (0, state+1), (0, (1 << 30)+752),
                             (1, 3), (1, 12-args[1]), (1, MAX), *changes):
            changed = list(args)
            changed[index] = value
            call(gate, changed, data)

    data = bytearray(SIZE)
    data[first-PAGE:first] = b'\x5a'*PAGE
    put(data, root, 3544385890552728392, 1, 1, 40, 105, 3552580688320940353,
        2, primary, 0, 2, 0, 0, 0, 0)
    for i, token in enumerate((5, 7)):
        put(data, root-88, token)
        put(data, root-64, token, token+3)
        put(data, root+160, 4*i+2)
        put(data, first, *[(0x8123456789abcdef + j*0x102030405060708 + i) & MAX for j in range(20)],
            (1 << 63) + i, token)
        held = alloc(data, 0, primary, 112, 1, 1)
        pair = alloc(held, 0, secondary, 248, 0, 3)
        full = alloc(pair, 0, 0, 272, 0, 3, 5)
        conversion = pt_regs(full[first:first+160])
        params = (state, token, 0, 5)
        mutations(build, params, full, (second-root, second-root+168, SIZE-root-8),
                  ((2, 1), (2, 1 << 32), (3, 0), (3, 5+(1 << 32))))
        built = full.copy()
        built[second:second+176] = conversion
        put(built, root+320, 4*i+1)
        call(build, params, full, secondary, built)
        call(build, params, built)

        log = root+328+i*176
        arguments = (state, token, secondary)
        mutations(consume, arguments, built, (), ((2, primary), (2, 0), (2, secondary+8)))
        for offset in range(0, 176, 8):
            for field in (second, log):
                damaged = built.copy()
                damaged[field+offset] ^= 1
                stopped = damaged.copy()
                count = offset if field == second else offset+8
                stopped[second:second+count] = bytes(count)
                stopped[log:log+offset] = conversion[:offset]
                call(consume, arguments, damaged, 0, stopped)
        used = full.copy()
        used[log:log+176] = conversion
        put(used, root+320, 4*i+2)
        call(consume, arguments, built, base+log, used)
        call(consume, arguments, used)
        call(finish, (state, token, 0), used)

        freed = alloc(used, 1, secondary, 296, 1, 1)
        alloc(freed, 1, secondary, 296, 1, 1, 7)
        arguments = (state, token, 0)
        mutations(finish, arguments, freed, (296, 304, 312), ((2, 7), (2, 1 << 32)))
        closed = freed.copy()
        put(closed, root+320, 4*i+4)
        call(finish, arguments, freed, secondary, closed)
        call(finish, arguments, closed)
        closed[first:second] = bytes(PAGE)
        data = alloc(closed, 1, primary, 136, 2, 0)
    return {'accepted': success, 'refused': refused, 'partial_scrubs': partial, 'guest_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    registers.build(options.compiler, options.core, options.output)
    with guarded() as address:
        result = exercise(options.output.resolve(), address)
    (options.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
