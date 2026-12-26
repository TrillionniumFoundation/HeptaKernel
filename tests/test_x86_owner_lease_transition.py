#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Guarded native-only data tests for HIA lease entry, capture and release closure."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_lease_transition as transition
from build_x86_owner_lease_transition import require, run, symbols
from test_x86_owner_reuse import MAX, PAGE, fixture


def exercise(folder, base):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'transition.so', folder / 'transition.o')
    provider = ct.CDLL(str(folder / 'transition.so'))
    enter = provider.hia_owner_irq_enter
    capture = provider.hia_owner_capture_commit
    close = provider.hia_owner_release_close
    for gate, count in ((enter, 3), (capture, 2), (close, 3)):
        gate.argtypes = [ct.c_uint64] * count
        gate.restype = ct.c_uint64
    names = symbols(folder / 'guest.elf')
    transition.layout(names)
    slots, counter = base + 1032, base + 64
    accepted = rejected = 0

    def offset(key):
        return 64 if key == 'interrupt_count' else 1032 + names[key] - names['task0_frame']

    def put(data, key, value):
        struct.pack_into('<Q', data, offset(key), value)

    def invoke(gate, args, data, result=0, wanted=None):
        nonlocal accepted, rejected
        ct.memmove(base, bytes(data), PAGE)
        value = gate(*args)
        require(value == result and ct.string_at(base, PAGE) == bytes(data if wanted is None else wanted),
                f'{gate.__name__} result or complete data page differs for {args}')
        if result:
            accepted += 1
        else:
            rejected += 1

    common = {
        'owner_registration_guard_lo': 0x31415926, 'owner_registration_guard_hi': 0x27182818,
        'owner_epoch_guard_lo': 0x16180339, 'owner_epoch_guard_hi': 0x14142135,
        'owner_lease_free_expected': 2, 'owner_lease_failure_phase': 0,
    }

    def initial(fields):
        data = bytearray([0xa5]) * PAGE
        for key, value in {**common, **fields}.items():
            put(data, key, value)
        return data

    def mutations(gate, args, data, fields, changes):
        for key in (*common, *fields):
            for bit in range(64):
                corrupted = data.copy()
                corrupted[offset(key) + bit // 8] ^= 1 << (bit % 8)
                invoke(gate, args, corrupted)
        for index, value in ((0, 0), (0, MAX-7), (0, base-PAGE+1), *changes):
            bad = list(args)
            bad[index] = value
            invoke(gate, bad, data)

    for n in (0, 1, 2, 3, (1 << 32)+1, MAX-1, MAX):
        fields = {
            'owner_epoch': 3, 'owner_lease_phase': 3 if n else 1, 'owner_lease_held': 3 if n else 0,
            'active_task': n, 'interrupt_count': n, 'owner_lease_prior': max(n-1, 0),
        }
        if n == 0:
            fields['owner_lease_last_result'] = 2
        data = initial(fields)
        args = slots, counter, 1 if n else 3
        if n == MAX:
            invoke(enter, args, data)
        else:
            mutations(enter, args, data, fields, (
                (1, 0), (1, slots), (1, slots+8), (1, counter+1), (2, 0), (2, 3 if n else 1),
                (2, (1 << 32) + args[2]),
            ))
        running = data.copy()
        put(running, 'owner_lease_held', 3)
        put(running, 'owner_lease_phase', 2)
        put(running, 'owner_lease_prior', n)
        if not n:
            put(running, 'owner_lease_last_result', 3)
        if n < MAX:
            put(running, 'interrupt_count', n+1)
            invoke(enter, args, data, n+1, running)
            invoke(enter, args, running)
        put(running, 'captured_frames', n)
        put(running, 'owner_lease_selected_cell', slots + (n & 1)*8 if n else 0)
        if n == MAX:
            invoke(capture, (slots, 1), running)
            continue
        wanted = running.copy()
        selected = slots + (1 - (n & 1))*8
        put(wanted, 'captured_frames', n+1)
        put(wanted, 'owner_lease_selected_cell', selected)
        invoke(capture, (slots, 1), running, selected, wanted)
        invoke(capture, (slots, 1), wanted)
        keys = ('owner_epoch', 'owner_lease_held', 'owner_lease_phase', 'active_task',
                'owner_lease_prior', 'captured_frames', 'owner_lease_selected_cell')
        mutations(capture, (slots, 1), running, keys, ((1, 0), (1, 2), (1, (1 << 32)+1)))
    for token in (3, 5, 7):
        fields = {
            'owner_epoch': token+1, 'owner_lease_held': token, 'task0_frame': 0,
            'task1_frame': 0, 'irq_dispatch_slot': 0, 'owner_lease_phase': 5 if token == 3 else token+3,
        }
        data = initial(fields)
        args = slots, token, token+1
        mutations(close, args, data, fields, (
            (1, 0), (1, token+2), (1, MAX), (2, 0), (2, token), (2, token+2), (2, (1 << 32)+token+1),
        ))
        wanted = data.copy()
        put(wanted, 'owner_lease_held', 0)
        put(wanted, 'owner_lease_phase', token+3)
        invoke(close, args, data, token+1, wanted)
        invoke(close, args, wanted)
    return {'accepted': accepted, 'refused': rejected, 'privileged_calls': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    transition.build(options.compiler, options.output)
    with fixture() as page:
        result = exercise(options.output.resolve(), page)
    (options.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
