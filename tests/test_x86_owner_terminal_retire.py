#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native f0 retirement data checks on guarded low-memory fixtures."""
import argparse
import ctypes as ct
import json
import mmap
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import build_x86_owner_terminal_retire as terminal
from build_x86_owner_terminal_retire import require, run, symbols

MAX = (1 << 64) - 1


def exercise(folder):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'terminal.so', folder / 'terminal.o')
    gate = ct.CDLL(str(folder / 'terminal.so')).hia_owner_terminal_retire
    gate.argtypes = [ct.c_uint64] * 6
    gate.restype = ct.c_uint64
    names = symbols(folder / 'guest.elf')
    terminal.layout(names)
    libc = ct.CDLL(None)
    libc.mmap.restype = ct.c_void_p
    libc.mmap.argtypes = [ct.c_void_p, ct.c_size_t, ct.c_int, ct.c_int, ct.c_int, ct.c_long]
    libc.munmap.argtypes = [ct.c_void_p, ct.c_size_t]
    page = mmap.PAGESIZE
    total = page * 3
    raw = libc.mmap(0x10000000, total, 0, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, 0)
    require(raw and raw != ct.c_void_p(-1).value, 'mapping unavailable')
    try:
        base = raw + page
        require(raw + total <= 1 << 30, 'host did not honor low address hint')
        require(libc.mprotect(ct.c_void_p(base), page, mmap.PROT_READ | mmap.PROT_WRITE) == 0,
                'failed to map middle page')
        frame0, frame1 = base + 64, base + 512
        slots = base + 1024
        start, end = names['owner_terminal_park'], names['task0_end']
        args = (slots, names['irq_dispatch'], frame0, frame1, start, end)
        accepted = rejected = 0

        def offset(key):
            return 1024 + names[key] - names['task0_frame']

        def put(data, key, value):
            struct.pack_into('<Q', data, offset(key), value)

        def invoke(blob, expected, result, parameters=args):
            ct.memmove(base, bytes(blob), page)
            value = gate(*parameters)
            require(value == result and ct.string_at(base, page) == bytes(expected),
                    'terminal return or complete page differs')

        for n in (0, 7, 8, 9, 10, 11, 2**32 + 1, 2**63 + 1, MAX - 2, MAX):
            data = bytearray([0xa5]) * page
            fields = {
                'task0_frame': frame0, 'task1_frame': 0, 'task0_departures': 1, 'task1_departures': 1,
                'irq_dispatch_slot': names['irq_dispatch'], 'owner_registration_guard_lo': 0x31415926,
                'owner_registration_guard_hi': 0x27182818, 'owner_epoch_guard_lo': 0x16180339,
                'owner_epoch_guard_hi': 0x14142135, 'owner_epoch': 3, 'owner_lease_held': 3,
                'owner_lease_phase': 3, 'owner_lease_failure_phase': 0, 'owner_lease_free_expected': 2,
                'owner_lease_selected_frame': frame1, 'owner_lease_last_result': frame1,
                'owner_lease_selected_cell': slots + 8, 'active_task': n, 'owner_lease_prior': (n - 1) & MAX,
                'captured_frames': n, 'actual_switches': n, 'native_owner_publications': n,
            }
            for key, value in fields.items():
                put(data, key, value)
            struct.pack_into('<Q', data, frame0 - base + 120, start)
            if not (n & 1 and 9 <= n < MAX):
                invoke(data, data, 0)
                rejected += 1
                continue
            wanted = data.copy()
            put(wanted, 'task0_frame', 0)
            put(wanted, 'irq_dispatch_slot', 0)
            put(wanted, 'owner_lease_phase', 5)
            invoke(data, wanted, 1)
            accepted += 1
            invoke(wanted, wanted, 0)
            rejected += 1
            for key in fields:
                for bit in range(64):
                    bad = data.copy()
                    bad[offset(key) + bit // 8] ^= 1 << (bit % 8)
                    invoke(bad, bad, 0)
                    rejected += 1
            for ip in (start - 1, end, start + 2**32):
                bad = data.copy()
                struct.pack_into('<Q', bad, frame0 - base + 120, ip)
                invoke(bad, bad, 0)
                rejected += 1
        # Invalid geometry must short-circuit before touching a guard page.
        for index, value in ((0, slots + 1), (0, frame1), (0, MAX - 7), (1, 0),
                             (2, 0), (2, frame1), (2, frame0 + 8), (3, slots),
                             (3, MAX - 15), (4, end), (5, start)):
            inputs = list(args)
            inputs[index] = value
            inputs[2] = raw if index not in (2, 3) else inputs[2]
            invoke(data, data, 0, inputs)
            rejected += 1
        return {'retired': accepted, 'refused': rejected, 'lease_release_calls': 0}
    finally:
        require(libc.munmap(raw, total) == 0, 'unmap failed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    terminal.build(args.compiler, args.output)
    result = exercise(args.output.resolve())
    (args.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
