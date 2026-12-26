#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check every constructed frame byte and initial lease field on a guarded host mapping."""
import argparse
import ctypes as ct
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_x86_owner_boot_context as context
from build_x86_owner_boot_context import require, run, symbols
from test_x86_owner_pmm_job import MAX, SIZE, guarded


def exercise(folder, base):
    run('ld', '-shared', '-z', 'noexecstack', '-o', folder / 'ctx.so', folder / 'bootctx.o')
    lib = ct.CDLL(str(folder / 'ctx.so'))
    prepare, commit = lib.hia_owner_boot_prepare, lib.hia_owner_boot_commit
    prepare.argtypes = [ct.c_uint64]*6
    commit.argtypes = [ct.c_uint64]*2
    prepare.restype = commit.restype = ct.c_uint64
    names = symbols(folder / 'guest.elf')
    context.layout(names)
    rejected = 0

    def at(label):
        return names[label] - names['pml4'] if isinstance(label, str) else label

    def address(label):
        return base + at(label)

    def put(data, key, *values):
        struct.pack_into(f'<{len(values)}Q', data, at(key), *values)

    def invoke(gate, args, data, result=0, expected=None):
        nonlocal rejected
        ct.memmove(base, bytes(data), SIZE)
        value = gate(*args)
        wanted = data if expected is None else expected
        require(value == result and ct.string_at(base, SIZE) == bytes(wanted),
                f'{gate.__name__} result or complete mapping differs for {args}')
        if value == 0:
            rejected += 1

    def flips(gate, args, data, fields, badargs):
        for offset in fields:
            for bit in (0, 31, 32, 63):
                bad = data.copy()
                bad[at(offset)+bit//8] ^= 1 << (bit%8)
                invoke(gate, args, bad)
        for index, value in ((0, 0), (0, MAX-7), (0, base-4095), (0, base+8), *badargs):
            changed = list(args)
            changed[index] = value
            invoke(gate, changed, data)

    slots = address('task0_frame')
    control = address('stack64_top')
    frames = [address(f'task{i}_stack_top') - 160 for i in (0, 1)]
    args = slots, control, names['task0_loop'], names['task1_loop'], names['task_done'], names['irq_dispatch']
    initial = bytearray(SIZE)
    # Nonzero unrelated locations must survive every operation.
    put(initial, 'saved_gs_base', 0xdeadcafe)
    put(initial, 'irq_dispatch_slot', names['irq_dispatch'])
    for i in (0, 1):
        put(initial, at(f'task{i}_stack')+8, MAX)
    ready = initial.copy()
    put(ready, 'resume_rsp', control)
    put(ready, at('resume_frame')+120, names['task_done'], 24, 2, control, 16)
    for i, frame in enumerate(frames):
        regs = [(i+1)*0x100000 + 1 + 0x111*j for j in reversed(range(15))]
        put(ready, frame-base, *regs, names[f'task{i}_loop'], 24, 0x202, frame+160, 16)
        put(ready, f'task{i}_stack', 0x12345678)
        put(ready, f'task{i}_stack_top', 0x23456789)
    put(ready, 'task1_frame', frames[1])
    guards = {
        'schedule_guard_lo': 0x76543210, 'schedule_guard_hi': 0x11223344,
        'owner_registration_guard_lo': 0x31415926, 'owner_registration_guard_hi': 0x27182818,
        'owner_epoch_guard_lo': 0x16180339, 'owner_epoch_guard_hi': 0x14142135,
    }
    for key, value in guards.items():
        put(ready, key, value)
    invoke(prepare, args, initial, frames[0], ready)
    invoke(prepare, args, ready)
    fields = [at('task0_stack'), at('task1_stack'), at('irq_dispatch_slot')]
    for start, size in ((frames[0]-base, 168), (frames[1]-base, 168),
                        (at('resume_frame'), 168), (at('task0_frame'), 120),
                        (at('captured_frames'), 264)):
        fields.extend(range(start, start+size, 8))
    flips(prepare, args, initial, fields, ((1, control+16), (2, 0), (2, args[3]), (3, args[4]),
                                          (4, args[5]), (5, control), (5, args[5]+1)))
    # Supply a simulated native registration result for the data-only host test.
    # The guest verifies the actual f19 return and argument registers.
    registered = ready.copy()
    put(registered, 'owner_registration', 3544411269800087368, 1, address('owner_epoch'),
        address('active_task'), slots, slots+8, 0, 1, frames[0]+160, frames[1]+160)
    put(registered, 'owner_epoch', 2)
    published = registered.copy()
    put(published, 'owner_lease_phase', 1)
    put(published, 'owner_lease_free_expected', 2)
    put(published, 'owner_lease_last_result', 2)
    invoke(commit, (slots, 2), registered, frames[0], published)
    invoke(commit, (slots, 2), published)
    fields = ('task0_frame', 'task1_frame', 'active_task', *guards, 'owner_epoch',
              *range(at('owner_registration'), at('owner_registration')+80, 8),
              *range(at('owner_lease_free_expected'), at('owner_lease_last_result')+8, 8))
    flips(commit, (slots, 2), registered, fields, ((1, 0), (1, 1), (1, 3), (1, (1 << 32)+2)))
    return {'accepted': 2, 'refused': rejected, 'native_lease_initializations': 0}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', required=True, type=Path)
    parser.add_argument('--core', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    options = parser.parse_args()
    context.build(options.compiler, options.core, options.output)
    with guarded() as base:
        result = exercise(options.output.resolve(), base)
    (options.output / 'host.json').write_text(json.dumps(result, sort_keys=True) + '\n')
    print(result)
