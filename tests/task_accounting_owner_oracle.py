#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent record/state oracle for the serialized accounting owner.

This is a Python data model. It does not compile or execute the HIA subject.
"""
from __future__ import annotations

import struct

MASK = (1 << 64) - 1
MAGIC = int.from_bytes(b"HIAACO01", "little")


def pack(*words):
    return struct.pack("<" + "Q" * len(words), *(word & MASK for word in words))


def words(raw):
    return struct.unpack("<" + "Q" * (len(raw) // 8), raw)


def status(value):
    return value & MASK


def raw_value(page=12, counters=()):
    return pack(1, page, *(tuple(counters) or (0,) * 9))


def canonical(state):
    if len(state) != 328:
        return False
    header = words(state[:64])
    if not (header[0] == MAGIC and header[1] == 1
            and 1 <= header[2] <= (1 << 31) - 1 and header[3] > 0
            and header[4] > 0 and 10 <= header[5] <= 63
            and header[6:] == (0, 0)):
        return False
    records = [state[i:i + 88] for i in (64, 152, 240)]
    return (all(words(raw[:16]) == (1, header[5]) for raw in records)
            and records[0] == records[2])


def admit(request, state):
    version, pid, incarnation, revision = words(request[:32])
    if version != 1:
        return status(-22)
    if not canonical(state):
        return status(-5)
    header = words(state[:64])
    if (pid, incarnation, revision) != header[2:5]:
        return status(-11)
    return 0


def initialize(config, state, lengths=None):
    sizes = lengths or (len(config), len(state))
    if sizes != (32, 328):
        return status(-22), state
    version, pid, incarnation, page = words(config)
    if not (version == 1 and 1 <= pid <= (1 << 31) - 1
            and incarnation > 0 and 10 <= page <= 63):
        return status(-22), state
    if any(state):
        return status(-114), state
    new = pack(MAGIC, 1, pid, incarnation, 1, page, 0, 0) + raw_value(page) * 3
    return 0, new


def publish(request, state, lengths=None):
    sizes = lengths or (len(request), len(state))
    if sizes != (208, 328):
        return status(-22), state
    code = admit(request, state)
    if code:
        return code, state
    previous = words(request[:32])[3]
    if previous == MASK:
        return status(-75), state
    page = words(state[:64])[5]
    own, children = request[32:120], request[120:208]
    if any(words(raw[:16]) != (1, page) for raw in (own, children)):
        return status(-22), state
    header = list(words(state[:64]))
    header[4] = previous + 1
    return 0, pack(*header) + own + children + own


def snapshot(request, state, output, lengths=None):
    sizes = lengths or (len(request), len(state), len(output))
    if sizes != (32, 328, 264):
        return status(-22), output
    code = admit(request, state)
    return (code, output) if code else (0, state[64:328])


def project(raw):
    """Native x86-64 rusage layout using exact Python integer arithmetic."""
    version, page, user, system, peak, minor, major, inp, out, voluntary, involuntary = words(raw)
    assert version == 1 and 10 <= page <= 63

    def timeval(bits):
        signed = bits if bits < (1 << 63) else bits - (1 << 64)
        seconds, nanoseconds = divmod(signed, 1_000_000_000)
        return seconds, nanoseconds // 1000

    return pack(*timeval(user), *timeval(system), peak * (1 << (page - 10)),
                0, 0, 0, minor, major, 0, inp, out, 0, 0, 0, voluntary, involuntary)


def getrusage(which, values, work):
    assert len(values) == 264 and len(work) == 288
    selector = which & 0xFFFFFFFF
    if selector not in (0, 1, 0xFFFFFFFF):
        return status(-22), work
    offset = {0: 0, 0xFFFFFFFF: 88, 1: 176}[selector]
    result = project(values[offset:offset + 88])
    return 0, result + result
