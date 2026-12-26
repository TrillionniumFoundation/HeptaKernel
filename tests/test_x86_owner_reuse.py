#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Invoke the native launch and accounting gates on guarded low-address pages."""
import argparse
from contextlib import contextmanager
import ctypes as ct
import json
import mmap
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import build_x86_owner_reuse as reuse
from build_x86_owner_reuse import require, run, symbols

MAX = (1 << 64) - 1
PAGE = mmap.PAGESIZE


@contextmanager
def fixture():
    libc = ct.CDLL(None)
    libc.mmap.restype = ct.c_void_p
    libc.mmap.argtypes = [ct.c_void_p, ct.c_size_t, ct.c_int, ct.c_int, ct.c_int, ct.c_long]
    libc.munmap.argtypes = [ct.c_void_p, ct.c_size_t]
    size = PAGE * 3
    addr = libc.mmap(0x10000000, size, 0, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, 0)
    require(addr and addr != ct.c_void_p(-1).value, 'failed to map data pages')
    try:
        require(addr + size <= 1 << 30, 'low address hint unavailable')
        require(libc.mprotect(ct.c_void_p(addr + PAGE), PAGE, mmap.PROT_READ | mmap.PROT_WRITE)
                == 0, 'failed to set data page protection')
        yield addr + PAGE
    finally:
        require(libc.munmap(addr, size) == 0, 'failed to unmap data pages')


def exercise(folder, base):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'reuse.so', folder / 'reuse.o')
    library = ct.CDLL(str(folder / 'reuse.so'))
    prepare = library.hia_owner_reuse_prepare
    account = library.hia_owner_reuse_account
    prepare.argtypes = [ct.c_uint64] * 6
    account.argtypes = [ct.c_uint64] * 4
    prepare.restype = account.restype = ct.c_uint64
    names = symbols(folder / 'guest.elf')
    reuse.layout(names)
    slots = base + 1032
    target = names['owner_reuse_job']
    initial = names['task_done'], names['stack64_top']
    sp = [names[f'task{i}_stack_top'] - 160 for i in (0, 1)]
    progress = [(1 << 32) + 9, (1 << 63) + 7]
    accepted = rejected = 0

    def offset(key):
        return 1032 + names[key] - names['task0_frame'] if isinstance(key, str) else key

    def put(blob, key, value):
        struct.pack_into('<Q', blob, offset(key), value)

    def invoke(gate, args, data, wanted=None, result=0):
        nonlocal accepted, rejected
        ct.memmove(base, bytes(data), PAGE)
        actual = gate(*args)
        require(actual == result and ct.string_at(base, PAGE) == bytes(data if wanted is None else wanted),
                f'{gate.__name__} result or full page differs for {args}')
        if result == 0:
            rejected += 1
        else:
            accepted += 1

    def mutants(gate, args, data, keys):
        for key in keys:
            for bit in range(64):
                bad = data.copy()
                bad[offset(key) + bit // 8] ^= 1 << (bit % 8)
                invoke(gate, args, bad)

    def bad_arguments(gate, args, data, cases):
        for index, value in cases:
            altered = list(args)
            altered[index] = value
            invoke(gate, altered, data)

    data = bytearray([0xa5]) * PAGE
    frame = offset('resume_frame')
    words = [0] * 15 + [initial[0], 24, 2, initial[1], 16]
    struct.pack_into('<20Q', data, frame, *words)
    for key in ('task0_frame', 'task1_frame', 'irq_dispatch_slot', 'owner_lease_failure_phase'):
        put(data, key, 0)
    put(data, 'owner_lease_phase', 6)
    for i in (0, 1):
        put(data, offset('owner_registration') + 64 + 8*i, sp[i] + 160)
        put(data, f'task{i}_progress', progress[i])
        put(data, f'task{i}_last_progress', 0)
    for i, token in enumerate((5, 7)):
        # Model the caller after off-stack release and fresh acquisition.
        # The guest separately exercises the real privileged control path.
        put(data, 'owner_lease_held', 0)
        put(data, 'owner_epoch', token)
        oldip, oldsp = initial if i == 0 else (target, sp[0])
        args = slots, token, oldip, oldsp, target, sp[i]
        top = offset('owner_registration') + 64 + 8*i
        common = ('owner_lease_held', 'owner_epoch', 'owner_lease_phase', top)
        mutants(prepare, args, data, (*range(frame, frame + 160, 8), *common,
                                      'task0_frame', 'task1_frame', 'irq_dispatch_slot',
                                      'owner_lease_failure_phase'))
        bad_arguments(prepare, args, data, (
            (0, 0), (0, 168), (0, MAX-7), (0, base-PAGE+1), (0, slots+8),
            (1, 3), (1, token+1), (1, 12-token), (1, MAX), (2, oldip+1), (3, oldsp+16),
            (4, 0), (4, 1 << 30), (5, sp[1-i]), (5, 16384), (5, sp[i]+8), (5, base+frame),
        ))
        launched = data.copy()
        put(launched, 'owner_lease_held', token)
        put(launched, 'owner_lease_phase', token+2)
        for delta, value in ((72, slots), (80, token), (120, target), (144, sp[i])):
            put(launched, frame+delta, value)
        invoke(prepare, args, data, launched, base+frame)
        invoke(prepare, args, launched)
        save = slots, token, sp[i], 1
        record = f'task{i}_last_progress'
        mutants(account, save, launched, (*common, record))
        bad_arguments(account, save, launched, (
            (0, 0), (0, MAX-7), (0, base-PAGE+1), (1, 3), (1, token+1), (1, 12-token), (1, MAX),
            (2, 0), (2, MAX), (2, sp[i]+8), (2, sp[1-i]), (3, 0), (3, 2), (3, (1 << 32)+1),
        ))
        bad = launched.copy()
        put(bad, f'task{i}_progress', 0)
        invoke(account, save, bad)
        data = launched.copy()
        put(data, record, progress[i])
        put(data, 'owner_lease_phase', token+3)
        invoke(account, save, launched, data, progress[i])
        invoke(account, save, data)
    return {'accepted': accepted, 'rejected': rejected, 'fresh_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    reuse.build(args.compiler, args.output)
    with fixture() as page:
        result = exercise(args.output.resolve(), page)
    (args.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
