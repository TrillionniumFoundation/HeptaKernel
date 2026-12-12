#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent stat ABI observations for the actual disk-init frame bridge."""
from __future__ import annotations

import struct

import ext2_vfs_host_support as host
import usercopy_syscall_support as raw

MASK = (1 << 64) - 1
STAT_BYTES = 144
STAT_OBSERVATIONS_AT = 8192


def stat_record(model, descriptor):
    """Encode the declared resident filesystem metadata, without native code."""
    slot = descriptor & 0xffffffff
    if slot >= len(model.fds) or model.fds[slot][1] is None:
        return None
    description = model.ofds[model.fds[slot][1]]
    inode = description[1]
    result = bytearray(STAT_BYTES)
    struct.pack_into('<QQQIIII', result, 0, 1, inode + 1, 1,
                     0o100600, 0, 0, 0)
    struct.pack_into('<Qqqq', result, 40, 0, model.inodes[inode][1], 4096, 8)
    return bytes(result)


def expected_fstat(model, descriptor, address, user):
    record = stat_record(model, descriptor)
    if record is None:
        return (-9) & MASK, user
    if not host.USER_BASE <= address <= host.USER_BASE + len(user) - STAT_BYTES:
        return (-14) & MASK, user
    offset = address - host.USER_BASE
    return 0, user[:offset] + record + user[offset + STAT_BYTES:]


def qualify_frame_fstat(execute, rng, report, captured):
    """Run metadata through the loaded runtime object, including frame capture."""
    calls = 0
    for first_size, second_size in ((0, 4096), (1, 511), (512, 513), (3073, 2399)):
        model = host.imported_model(rng.randbytes(first_size), rng.randbytes(second_size))
        model.operate(0, 1, 1)
        model.operate(1, 0)
        model.operate(0, 2, 3)
        model.operate(7, 1, 17, 0)
        state = host.canonical(model)
        context = (host.namespace() + rng.randbytes(224 + 4192) + state
                   + rng.randbytes(144) + bytes(32))
        for descriptor in (0, 1, 2, (0x13579bdf << 32) | 1, 7, -1, 8):
            for address in (host.USER_BASE, host.USER_BASE + 17,
                            host.USER_BASE + 4096 - STAT_BYTES,
                            host.USER_BASE - 1,
                            host.USER_BASE + 4097 - STAT_BYTES, 0, MASK):
                registers = {name: rng.getrandbits(64) for name in raw.SAVED_ORDER}
                registers.update(rax=(rng.getrandbits(32) << 32) | 5,
                                 rdi=descriptor, rsi=address)
                frame, saved = captured(registers)
                user = rng.randbytes(4096)
                value, after = expected_fstat(model, descriptor, address, user)
                expected_context = context[:13536] + saved + host.words(1, value) + bytes(32)
                execute(f'fstat-{first_size}-{second_size}-{descriptor}-{address}',
                        frame, user, context, 0,
                        (frame[:112] + host.words(value) + frame[120:], after, expected_context))
                calls += 1
        # A malformed graph cannot expose a fabricated stat or touch user bytes.
        invalid = bytearray(context)
        struct.pack_into('<Q', invalid, 4512 + 424, 99)
        registers.update(rax=5, rdi=0, rsi=host.USER_BASE + 512)
        frame, saved = captured(registers)
        value = (-5) & MASK
        execute(f'fstat-malformed-{first_size}', frame, user, bytes(invalid), 0,
                (frame[:112] + host.words(value) + frame[120:], user,
                 bytes(invalid[:13536]) + saved + host.words(1, value) + bytes(32)))
        calls += 1
    report['fstat_calls'] = calls
