#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate intermediate work pages, allocator transitions and partial refusals on a host."""
import argparse
from contextlib import contextmanager
import ctypes as ct
import json
import mmap
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import build_x86_owner_pmm_job as pmm
from build_x86_owner_pmm_job import require, run, symbols

PAGE = 4096
SIZE = 19*PAGE
MAX = (1 << 64) - 1


@contextmanager
def guarded():
    libc = ct.CDLL(None)
    libc.mmap.restype = ct.c_void_p
    libc.mmap.argtypes = [ct.c_void_p, ct.c_size_t, ct.c_int, ct.c_int, ct.c_int, ct.c_long]
    libc.munmap.argtypes = [ct.c_void_p, ct.c_size_t]
    length = SIZE + 2*PAGE
    raw = libc.mmap(0x10000000, length, 0, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, 0)
    require(raw and raw != ct.c_void_p(-1).value, 'mmap failed')
    try:
        require(mmap.PAGESIZE == PAGE and raw + length <= 1 << 30, 'low address geometry')
        require(libc.mprotect(ct.c_void_p(raw+PAGE), SIZE, mmap.PROT_READ | mmap.PROT_WRITE) == 0,
                'mprotect failed')
        yield raw + PAGE
    finally:
        require(libc.munmap(raw, length) == 0, 'munmap failed')


def exercise(folder, base):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'pmm.so',
        folder / 'pagejob.o', folder / 'allocator.o')
    provider = ct.CDLL(str(folder / 'pmm.so'))
    begin, copy, consume, finish = [getattr(provider, name) for name in pmm.EXPORTS]
    allocator = provider.hia_owner_pmm_page
    for gate, count in ((begin, 2), (copy, 5), (consume, 4), (finish, 3), (allocator, 6)):
        gate.argtypes = [ct.c_uint64] * count
        gate.restype = ct.c_uint32 if gate is allocator else ct.c_uint64
    names = symbols(folder / 'guest.elf')
    pmm.layout(names)
    accepted = refused = partial = 0

    def offset(key):
        return names[key] - names['pml4'] if isinstance(key, str) else key

    def put(blob, key, *values):
        struct.pack_into(f'<{len(values)}Q', blob, offset(key), *values)

    def invoke(gate, args, before, result=0, after=None):
        nonlocal accepted, refused, partial
        ct.memmove(base, bytes(before), SIZE)
        actual = gate(*args)
        expected = before if after is None else after
        require(actual == result and ct.string_at(base, SIZE) == bytes(expected),
                f'{gate.__name__} return or complete mapping differs for {args}')
        if (actual == 0) == (gate is allocator):
            accepted += 1
        else:
            refused += 1
            if gate is not allocator and expected != before:
                partial += 1

    def mutations(gate, args, data, fields, changes):
        for field in fields:
            for bit in (0, 32, 63):
                bad = data.copy()
                bad[offset(field) + bit//8] ^= 1 << (bit%8)
                invoke(gate, args, bad)
        for index, value in ((0, base-PAGE+1), (0, MAX), (0, 0), (1, 3), (1, 12-args[1]), *changes):
            invalid = list(args)
            invalid[index] = value
            invoke(gate, invalid, data)

    def alloc(before, after, op, value, status=0):
        request = struct.pack('<4Q', op, value, 0, 0)
        buf = ct.create_string_buffer(request)
        reply = offset('owner_pmm_free_reply' if op else 'owner_pmm_alloc_reply')
        args = ct.addressof(buf), 32, base + reply, 24, state, 105
        put(after, reply, status, 0 if status else page, MAX if status else 0)
        invoke(allocator, args, before, status, after)
        require(buf.raw == request + b'\0', 'allocator changed request')

    root = offset('owner_pmm_state')
    state = base + root
    work = offset('owner_pmm_work')
    page = base + work
    reserve = page - PAGE
    require(root == 66288 and work == SIZE-PAGE, 'test layout')
    data = bytearray(SIZE)
    data[work-PAGE:work] = b'\x5a'*PAGE
    for i, token in enumerate((5, 7)):
        ticks = (1 << (32 if i == 0 else 63)) + 11
        stack = f'task{i}_stack_top'
        raw = offset(stack) - 160
        frame = base + raw
        words = [(i+1)*0x100000000 + j for j in range(15)]
        ip = names[f'task{i}_loop']
        put(data, raw, *words, ip, 24, 0x10202, frame+160, 16)
        put(data, offset('owner_registration') + 64 + 8*i, frame+160)
        put(data, f'task{i}_progress', ticks)
        put(data, f'task{i}_last_progress', ticks)
        put(data, 'owner_epoch', token)
        put(data, 'owner_lease_held', token)
        put(data, 'owner_lease_phase', token+3)

        prepared = data.copy()
        put(prepared, root, 3544385890552728392, 1, 1, 40, 105, 3552580688320940353,
            2, reserve, 1, 1, 0, 0, 0, 1)
        put(prepared, root+112, *([0]*6), i*4+1)
        mutations(begin, (state, token), data, range(root, root+(248 if i == 0 else 112), 8), ())
        invoke(begin, (state, token), data, page, prepared)
        invoke(begin, (state, token), prepared)

        allocated = prepared.copy()
        put(allocated, root+72, 0)
        put(allocated, root+104, 3)
        alloc(prepared, allocated, 0, 1)
        alloc(allocated, allocated.copy(), 0, 1, 5)
        alloc(allocated, allocated.copy(), 1, reserve, 7)
        shared = (*range(root, root+136, 8), 'owner_pmm_phase', 'owner_epoch',
                  'owner_lease_held', 'owner_lease_phase', offset('owner_registration') + 64 + 8*i,
                  f'task{i}_progress', f'task{i}_last_progress')
        params = state, token, ticks, frame
        changes = ((2, 0), (2, ticks+1), (3, frame+16), (3, MAX))
        mutations(copy, (*params, 0), allocated, (*shared, work, work+160, SIZE-8),
                  (*changes, (4, 1), (4, 1 << 32)))
        filled = allocated.copy()
        filled[work:work+160] = allocated[raw:raw+160]
        put(filled, work+160, ticks, token)
        put(filled, 'owner_pmm_phase', i*4+2)
        invoke(copy, (*params, 0), allocated, page, filled)
        invoke(copy, (*params, 0), filled)

        mutations(consume, params, filled, shared, changes)
        # A changed word causes an exact prefix scrub. The job must enter
        # quarantine and must never submit a release for this failed copy.
        for index in range(20):
            damaged = filled.copy()
            damaged[work + 8*index] ^= 1
            stopped = damaged.copy()
            stopped[work:work + 8*index] = bytes(8*index)
            put(stopped, work+160, 0, 0)
            invoke(consume, params, damaged, 0, stopped)
        used = allocated.copy()
        put(used, 'owner_pmm_phase', i*4+3)
        put(used, root+168+i*40, token, ticks, page, ip, frame)
        invoke(consume, params, filled, ip, used)
        invoke(consume, params, used)
        invoke(finish, (state, token, 0), used)

        released = used.copy()
        put(released, root+72, 1)
        put(released, root+104, 1)
        alloc(used, released, 1, page)
        alloc(released, released.copy(), 1, page, 7)
        mutations(finish, (state, token, 0), released, (*range(root, root+112, 8),
                  *range(root+136, root+168, 8)), ((2, 7), (2, 1 << 32)))
        data = released.copy()
        put(data, 'owner_pmm_phase', i*4+4)
        invoke(finish, (state, token, 0), released, page, data)
        invoke(finish, (state, token, 0), data)
    return {'accepted': accepted, 'refused': refused, 'partial_scrubs': partial, 'guest_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    pmm.build(options.compiler, options.core, options.output)
    with guarded() as address:
        result = exercise(options.output.resolve(), address)
    (options.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
