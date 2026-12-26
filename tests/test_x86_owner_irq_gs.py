#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exhaust frame offsets at admitted GS locations without executing privileged opcodes."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_irq_gs_qemu import gs, stack, require
from test_x86_owner_pmm_job import run, MAX


def exercise(folder):
    gs.dispatch.checked(folder / 'dispatch.o', stack.GS_PROVIDERS['dispatch'])
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / 'dispatch.so'
        run('ld', '-shared', '-z', 'noexecstack', '-o', path, folder / 'dispatch.o')
        gate = ct.CDLL(str(path)).hia_owner_gs_frame
        gate.argtypes = [ct.c_uint64]*3
        gate.restype = ct.c_uint64
        accepted = rejected = 0

        def check(raw, gs_base, flags, expected):
            nonlocal accepted, rejected
            value = gate(raw, gs_base, flags)
            require(value == expected, f'wrong GS gate at {raw:#x} {gs_base:#x} {flags:#x}')
            if expected:
                accepted += 1
            else:
                rejected += 1

        names = gs.dispatch.symbols(folder / 'guest.elf')
        gs.layout(names)
        # The first and last admitted page, plus the actual linked owner.
        for slots in (1118552+4096, names['task0_frame'], (1 << 30)-4096+344):
            base = slots + 128
            for offset in range(33113):
                check(slots-offset, base, 2, slots if offset in (16744, 344) else 0)
            for delta in (16744, 344):
                raw = slots-delta
                for bit in range(64):
                    check(raw ^ (1 << bit), base, 2, 0)
                    check(raw, base ^ (1 << bit), 2, 0)
                for flags in (0, 0x200, 0x202, 0x402, 0x602, MAX):
                    check(raw, base, flags, 0)
                for flags in (0x46, 0x82, 0x893):
                    check(raw, base, flags, slots)
        for slots in (0, 344, 1118552-4096, 1118552, (1 << 30)+344, MAX):
            for delta in (16744, 344):
                check((slots-delta) & MAX, (slots+128) & MAX, 2, 0)
    return {'accepted': accepted, 'refused': rejected, 'guest_boots': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='existing GS build')
    print(json.dumps(exercise(parser.parse_args().output.resolve()), sort_keys=True))
