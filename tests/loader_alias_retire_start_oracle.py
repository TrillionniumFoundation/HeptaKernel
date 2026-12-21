#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent process-memory model for the loader-alias coordinator.

Only ordinary observations are modeled here. No production source, author,
builder, privileged provider, or emitted object is imported.
"""
from __future__ import annotations
import random
import struct

U64 = (1 << 64) - 1
IMAGE_LOW, IMAGE_HIGH = 0x100000, 0x5df000
ROOT_BYTES = (320, 24576, 64)
REGIONS = ((0x100000, 4096), (0x10f000, 12288), (0x1ff000, 32768),
           (0x20f000, 12288), (0x300000, 4096), (0x5de000, 4096))
ALLOCATION_BYTES = sum(size for _, size in REGIONS)
LOG = 0x300000
STATE = 0x210000
DEFAULT_ARGS = (0x110000, 0x200000, 0x210100, STATE)
MAGIC = 0x4c41534f42533100
TEMPLATE = bytes((index * 37 + 11) & 255 for index in range(ALLOCATION_BYTES))


def offset(address, size):
    cursor = 0
    for base, length in REGIONS:
        if base <= address and address + size <= base + length:
            return cursor + address - base
        cursor += length
    return None


def read64(memory, address):
    index = offset(address, 8)
    if index is None:
        raise ValueError('ordinary observation address outside owned process memory')
    return struct.unpack_from('<Q', memory, index)[0]


def write64(memory, address, value):
    index = offset(address, 8)
    if index is None:
        raise ValueError('ordinary observation address outside owned process memory')
    struct.pack_into('<Q', memory, index, value & U64)


def admitted(args):
    request, tables, receipt, state = args
    if any(type(x) is not int or not 0 <= x <= U64 for x in args):
        raise ValueError('four u64 scalar words required')
    return (IMAGE_LOW <= state <= IMAGE_HIGH - 16 and state % 8 == 0
            and all(state + 16 <= other or other + size <= state
                    for other, size in zip((request, tables, receipt), ROOT_BYTES)))


def rotate(value, shift):
    return ((value << shift) | (value >> (64 - shift))) & U64


def pure_status(request, tables, receipt):
    return ((request + rotate(tables, 17)) & U64) ^ rotate(receipt, 41)


def before(case):
    memory = bytearray(TEMPLATE)
    args = case['args']
    write64(memory, LOG, case['provider_status'])
    write64(memory, LOG + 8, args[3])
    write64(memory, LOG + 16, 0)
    for position in range(24, 64, 8):
        write64(memory, LOG + position, 0xcacacacacacacaca ^ position)
    if offset(args[3], 16) is not None:
        assert args[3] + 16 <= LOG or LOG + 4096 <= args[3]
        write64(memory, args[3], case['count'])
        write64(memory, args[3] + 8, case['previous_status'])
    return bytes(memory)


def expected(case, original):
    if len(original) != ALLOCATION_BYTES:
        raise ValueError('complete ordinary allocation snapshot required')
    args = case['args']
    if not admitted(args):
        return 6, bytes(original)
    memory = bytearray(original)
    state = args[3]
    count = (read64(original, state) + 1) & U64
    previous = read64(original, state + 8)
    write64(memory, state, count)
    if case['mode'] == 'observed':
        write64(memory, LOG + 16, read64(original, LOG + 16) + 1)
        for index, value in enumerate((*args[:3], count, previous), start=3):
            write64(memory, LOG + index * 8, value)
        result = read64(original, LOG)
    elif case['mode'] == 'pure':
        result = pure_status(*args[:3])
    else:
        raise ValueError('unknown ordinary provider')
    write64(memory, state + 8, result)
    return result, bytes(memory)


def case(name, mode='observed', args=DEFAULT_ARGS, count=0, status=0,
         previous=0xfedcba9876543210):
    return dict(name=name, mode=mode, args=list(args), count=count,
                provider_status=status, previous_status=previous)


def cases():
    rows = []
    counters = (0, 1, 0xffffffff, 0x100000000, 1 << 63, U64 - 1, U64)
    statuses = (0, 1, 6, 9, 10, 16, 17, 0xffffffff, 0x100000000,
                0x100000006, U64)
    for i, count in enumerate(counters):
        for j, status in enumerate(statuses):
            rows.append(case(f'counter-{i}-status-{j}', count=count, status=status))
    states = (IMAGE_LOW, 0x10fff0, 0x110140, 0x1ffff0, 0x206000,
              0x2100f0, 0x210140, IMAGE_HIGH - 16)
    for i, state in enumerate(states):
        args = (*DEFAULT_ARGS[:3], state)
        assert admitted(args)
        rows.append(case(f'admitted-boundary-{i}', args=args, count=U64,
                         status=0x100000006))
    request, tables, receipt = DEFAULT_ARGS[:3]
    states = (0, 0xff000, IMAGE_LOW - 8, IMAGE_LOW + 1, IMAGE_HIGH - 8,
              IMAGE_HIGH, U64, U64 - 7, request, request - 8, request + 312,
              tables, tables - 8, tables + 24568, receipt, receipt - 8,
              receipt + 56)
    for i, state in enumerate(states):
        args = (*DEFAULT_ARGS[:3], state)
        assert not admitted(args)
        rows.append(case(f'refused-state-{i}', args=args, count=U64,
                         status=0x100000006))
    special = [(0, 0, 0), (U64, U64, U64), (1 << 32, 0, 0),
               (0, 1 << 32, 0), (0, 0, 1 << 32),
               (1 << 63, 1, 0x1000000000001),
               (0xffffffff, 0x100000000, 0x8000000000000001),
               (0x1122334455667788, 0x99aabbccddeeff00, 0x8877665544332211)]
    rng = random.Random(0x4c415332)
    special += [tuple(rng.getrandbits(64) for _ in range(3)) for _ in range(24)]
    for i, values in enumerate(special):
        args = (*values, STATE)
        assert admitted(args)
        rows.append(case(f'full-width-scalars-{i}', 'pure', args=args,
                         count=counters[i % len(counters)]))
    assert len(rows) == 134 and len({row['name'] for row in rows}) == len(rows)
    return rows


def control_case(mode):
    args = DEFAULT_ARGS if mode == 'observed' else (
        0x1122334455667788, 0x99aabbccddeeff00, 0x8877665544332211, STATE)
    if mode == 'pure':
        assert pure_status(*args[:3]) != pure_status(args[1], args[0], args[2])
    return case('compiled-control-witness', mode, args=args, count=0xffffffff,
                status=0x100000006)
