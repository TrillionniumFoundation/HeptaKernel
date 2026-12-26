#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native publication, exact poststate and handoff observation on Linux x86-64."""
import argparse
import ctypes as ct
import json
import mmap
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import build_x86_owner_handoff_publish as publish
from build_x86_owner_deferred_observe import require, run, symbols

MASK = (1 << 64) - 1
FIELDS = ('owner_registration_guard_lo', 'owner_registration_guard_hi',
          'owner_epoch_guard_lo', 'owner_epoch_guard_hi', 'owner_epoch',
          'owner_lease_held', 'owner_lease_phase', 'owner_lease_selected_frame',
          'owner_lease_last_result', 'owner_lease_prior', 'active_task',
          'actual_switches', 'native_owner_publications')


def exercise(output):
    run('ld', '-shared', '-z', 'noexecstack', '-o', output / 'handoff.so',
        output / 'observe.o', output / 'publish.o')
    shared = ct.CDLL(str(output / 'handoff.so'))
    gate = shared.hia_owner_handoff_publish
    observe = shared.hia_owner_deferred_observe
    for fn in (gate, observe):
        fn.argtypes = [ct.c_uint64] * 5
        fn.restype = ct.c_uint64
    names = symbols(output / 'guest.elf')
    publish.layout(names)
    # Hint only. Do not replace any existing host mapping.
    libc = ct.CDLL(None, use_errno=True)
    libc.mmap.restype = ct.c_void_p
    libc.mmap.argtypes = [ct.c_void_p, ct.c_size_t, ct.c_int, ct.c_int, ct.c_int, ct.c_long]
    libc.munmap.argtypes = [ct.c_void_p, ct.c_size_t]
    length = mmap.PAGESIZE
    mapping = libc.mmap(0x10000000, length, mmap.PROT_READ | mmap.PROT_WRITE,
                        mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, 0)
    require(mapping and mapping != ct.c_void_p(-1).value, 'mapping unavailable')
    try:
        require(mapping + length <= 1 << 30, 'host did not provide a low mapping')
        base = mapping + 64
        fields = {key: value - names['task0_frame'] + 64 for key, value in names.items()}
        record = mapping + fields['owner_registration_guard_lo']
        frames = [names[f'task{i}_stack_top'] - 160 for i in (0, 1)]

        def put(blob, name, value):
            struct.pack_into('<Q', blob, fields[name], value)

        def invoke(blob, expected, selected, result):
            ct.memmove(mapping, bytes(blob), length)
            actual = gate(record, base, selected, *frames)
            require(actual == result and ct.string_at(mapping, length) == bytes(expected),
                    'publication return or exact mapped bytes differ')

        accepted = rejected = observed = 0
        for prior in (0, 1, 2**32 - 1, 2**32, 2**63 - 1, 2**63, MASK - 3, MASK - 2, MASK - 1, MASK):
            index = 1 - (prior & 1)
            chosen = frames[index]
            initial = bytearray([0xa5]) * length
            values = (0x31415926, 0x27182818, 0x16180339, 0x14142135, 3, 3, 2, chosen,
                      chosen, prior, (prior + 1) & MASK, prior, prior)
            for name, value in zip(FIELDS, values, strict=True):
                put(initial, name, value)
            put(initial, 'owner_lease_selected_cell', base + 8 * index)
            put(initial, 'task0_frame', frames[0] if index else 0)
            put(initial, 'task1_frame', 0 if index else frames[1])
            if prior > MASK - 2:
                invoke(initial, initial, chosen, 0)
                rejected += 1
                continue
            expected = initial.copy()
            put(expected, 'actual_switches', prior + 1)
            put(expected, 'native_owner_publications', prior + 1)
            put(expected, 'owner_lease_phase', 3)
            invoke(initial, expected, chosen, chosen)
            accepted += 1
            require(observe(record, base, chosen, *frames) == 1 and
                    ct.string_at(mapping, length) == bytes(expected), 'next observation')
            observed += 1
            invoke(expected, expected, chosen, 0)
            rejected += 1
            for name in FIELDS:
                for bit in range(64):
                    bad = initial.copy()
                    bad[fields[name] + bit // 8] ^= 1 << (bit % 8)
                    invoke(bad, bad, chosen, 0)
                    rejected += 1
            for wrong in (0, chosen + 1, frames[1-index], chosen + (1 << 32)):
                bad = initial.copy()
                put(bad, 'owner_lease_selected_frame', wrong)
                put(bad, 'owner_lease_last_result', wrong)
                invoke(bad, bad, wrong, 0)
                rejected += 1
        for r, s in ((0, 4096), (8192, 0), (8193, 4096), (8192, 4097), (4096, 4096),
                     (4096 + 192, 4096), ((1 << 30) - 176, 4096), (MASK - 7, 4096), (8192, MASK - 7)):
            require(gate(r, s, frames[1], *frames) == 0, 'bad geometry admitted')
            rejected += 1
        return {'published': accepted, 'refused': rejected, 'subsequent_observations': observed}
    finally:
        require(libc.munmap(mapping, length) == 0, 'unmap failed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    publish.build(args.compiler, args.output)
    report = exercise(args.output.resolve())
    (args.output / 'host.json').write_text(json.dumps(report, sort_keys=True) + '\n')
    print(report)
