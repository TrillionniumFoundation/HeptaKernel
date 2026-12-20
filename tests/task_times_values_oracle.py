#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact integer model for native x86-64 supplied times(2) values."""
import struct

MASK = (1 << 64) - 1
INVALID = MASK - 21
HZ_VALUES = (100, 250, 300, 1000)
USER_HZ = 100
NSEC_PER_SEC = 1_000_000_000

def values(user=0, system=0, child_user=0, child_system=0, jiffies=0, hz=100, *, version=1):
    words = (version, user, system, child_user, child_system, jiffies, hz)
    assert all(type(value) is int and 0 <= value <= MASK for value in words)
    return struct.pack("<7Q", *words)

def clock_from_jiffies(jiffies, hz):
    assert 0 <= jiffies <= MASK and hz in HZ_VALUES
    tick_ns = (NSEC_PER_SEC + hz // 2) // hz
    quantum = NSEC_PER_SEC // USER_HZ
    # Reproduce the pinned C preprocessor selection and unsigned-u64 product.
    if tick_ns % quantum == 0:
        if hz < USER_HZ:
            return ((jiffies * USER_HZ) & MASK) // hz
        if hz > USER_HZ:
            return jiffies // (hz // USER_HZ)
        return jiffies
    return ((jiffies * tick_ns) & MASK) // quantum

def evaluate(snapshot, output, logical_lengths=None):
    assert type(snapshot) is bytes and type(output) is bytes
    lengths = (len(snapshot), len(output)) if logical_lengths is None else tuple(logical_lengths)
    assert len(lengths) == 2 and all(type(n) is int and 0 <= n <= MASK for n in lengths)
    if lengths != (56, 40):
        return INVALID, output, "refused"
    assert len(snapshot) == 56 and len(output) == 40
    version, user, system, child_user, child_system, jiffies, hz = struct.unpack("<7Q", snapshot)
    if version != 1 or hz not in HZ_VALUES:
        return INVALID, output, "refused"
    quantum = NSEC_PER_SEC // USER_HZ
    answer = (user // quantum, system // quantum, child_user // quantum,
              child_system // quantum, clock_from_jiffies(jiffies, hz))
    return 0, struct.pack("<5Q", *answer), "projected"
