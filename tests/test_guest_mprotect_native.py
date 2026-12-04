#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent physical-owner and permission models for bounded mprotect."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import random
import struct

from test_guest_anon_native import (PAGE, U64, VBASE, WINDOW, book, decode_book,
                                    map_model, transition, load, invoke)

ROOT = Path(__file__).resolve().parents[1]
SIDE_MAGIC = int.from_bytes(b'HKMP0001', 'little')
OWNER_SIZE = 1600


def owner(frames=(), protections=None, generation=1):
    frames = list(frames) + [0] * (64 - len(frames))
    if protections is None:
        protections = [3 if frame else 0 for frame in frames]
    else:
        protections = list(protections) + [0] * (64 - len(protections))
    rows = [value for row in zip(frames, protections) for value in row]
    return book(frames, generation) + struct.pack('<132Q', SIDE_MAGIC, 1, generation, 64, *rows)


def decode_side(data, physical_book):
    if len(data) != 1056 or (physical := decode_book(physical_book)) is None:
        return None
    generation, frames = physical
    magic, version, epoch, count, *values = struct.unpack('<132Q', data)
    if (magic, version, epoch, count) != (SIDE_MAGIC, 1, generation, 64):
        return None
    rows = list(zip(values[::2], values[1::2]))
    if [p for p, _ in rows] != frames:
        return None
    if any(prot not in (0, 1, 3) or (not frame and prot) for frame, prot in rows):
        return None
    return generation, frames, [p for _, p in rows]


def decode_owner(data):
    return decode_side(data[544:], data[:544]) if len(data) == OWNER_SIZE else None


def admit(address=VBASE, length=PAGE, protection=1, number=10):
    return struct.pack('<8Q', 0, number, address, length, protection, 0, 0, 0)


def commit(first, count, generation, protection):
    return struct.pack('<5Q', 2, first, count, generation, protection)


def sync_request(kind, first, count, before):
    return struct.pack('<4Q', 1, kind, first, count) + before[:544]


def model(req, rlen, before):
    def reply(status, value=-5, first=0, count=0, after=before):
        return status, struct.pack('<4Q', status, value & U64, first, count), after
    if rlen != 32:
        return 1, None, before
    if len(req) < 8:
        return reply(2)
    if len(before) != OWNER_SIZE:
        return reply(4)
    phase = struct.unpack_from('<Q', req)[0]
    if phase not in (0, 1, 2):
        return reply(3)
    if len(req) != (64, 576, 40)[phase]:
        return reply(2)
    if phase == 1:
        old = decode_side(before[544:], req[32:])
        after_book = decode_book(before[:544])
        if old is None or after_book is None:
            return reply(4)
        _, kind, first, count = struct.unpack_from('<4Q', req)
        if kind not in (1, 2) or not 0 <= first < 64 or not 1 <= count <= 64 or first + count > 64:
            return reply(6)
        generation, frames, protections = old
        new_generation, new_frames = after_book
        if generation == U64 or new_generation != generation + 1:
            return reply(5)
        selected = set(range(first, first + count))
        if any(frames[i] != new_frames[i] for i in range(64) if i not in selected):
            return reply(5)
        if kind == 1 and any(frames[i] or not new_frames[i] for i in selected):
            return reply(5)
        if kind == 2 and any(new_frames[i] for i in selected):
            return reply(5)
        if not any(frames[i] != new_frames[i] for i in selected):
            return reply(5)
        # Only selected rows change; the physical sidecar follows the complete new owner.
        new_protections = [((3 if kind == 1 else 0) if i in selected else p)
                           for i, p in enumerate(protections)]
        return reply(0, new_generation, first, count, owner(new_frames, new_protections, new_generation))
    decoded = decode_owner(before)
    if decoded is None:
        return reply(4)
    generation, frames, protections = decoded
    if phase == 0:
        _, nr, address, length, prot, *_ = struct.unpack('<8Q', req)
        if nr != 10:
            return reply(0, -38)
        if address % PAGE:
            return reply(0, -22)
        if length == 0:
            return reply(0, 0, U64, 0)
        if prot not in (0, 1, 3):
            return reply(0, -95)
        if not VBASE <= address < VBASE + WINDOW or length > VBASE + WINDOW - address:
            return reply(0, -12)
        first, count = (address - VBASE) // PAGE, (length + PAGE - 1) // PAGE
        if any(not frame for frame in frames[first:first + count]):
            return reply(0, -12)
        if all(p == prot for p in protections[first:first + count]):
            return reply(0, 0, U64, 0)
        return reply(0, 0, first, count)
    _, first, count, expected, prot = struct.unpack('<5Q', req)
    if prot not in (0, 1, 3) or not 0 <= first < 64 or not 1 <= count <= 64 or first + count > 64:
        return reply(6)
    if expected != generation:
        return reply(9)
    if generation == U64:
        return reply(10, -75)
    if any(not frame for frame in frames[first:first + count]):
        return reply(7)
    if all(p == prot for p in protections[first:first + count]):
        return reply(5)
    after = protections[:first] + [prot] * count + protections[first + count:]
    return reply(0, generation + 1, first, count, owner(frames, after, generation + 1))


def smoke(native):
    count = 0
    empty = owner()
    frames = [0x400000 + i * PAGE for i in range(64)]
    for state in (empty, owner(frames), owner(frames, [0, 1, 3] * 21 + [3]),
                  owner([frames[0], 0, frames[2]]), owner(frames, generation=U64)):
        for addr in (0, VBASE - PAGE, VBASE, VBASE + 1, VBASE + 63 * PAGE, VBASE + WINDOW):
            for length in (0, 1, PAGE, PAGE + 1, WINDOW, WINDOW + 1, U64):
                for prot in (0, 1, 3, 4, 8, U64):
                    req = admit(addr, length, prot)
                    assert invoke(native, req, state, 32, 32) == model(req, 32, state)
                    count += 1
        for first, pages in ((0, 1), (0, 64), (1, 2), (63, 1), (63, 2), (64, 1), (U64, 1), (0, 0)):
            for expected in (0, 1, U64):
                for prot in (0, 1, 3, 4):
                    req = commit(first, pages, expected, prot)
                    assert invoke(native, req, state, 32, 32) == model(req, 32, state)
                    count += 1
    # Real physical-ledger map then permission synchronization, including PROT_NONE retention.
    current = owner()
    for index in range(4):
        generation, physical, rights = decode_owner(current)
        mapped = map_model(transition(1, index, 1, generation, [frames[index]]), 32, current[:544])
        assert mapped[0] == 0
        req = sync_request(1, index, 1, current)
        stage = mapped[2] + current[544:]
        expected = model(req, 32, stage)
        assert invoke(native, req, stage, 32, 32) == expected
        current = expected[2]
        count += 1
    for prot in (0, 1, 3, 0):
        generation, physical, rights = decode_owner(current)
        req = commit(1, 2, generation, prot)
        expected = model(req, 32, current)
        assert expected[0] == 0 and invoke(native, req, current, 32, 32) == expected
        assert decode_owner(expected[2])[1] == physical
        current = expected[2]
        count += 1
    generation, physical, rights = decode_owner(current)
    unmapped = map_model(transition(2, 1, 2, generation), 32, current[:544])
    assert unmapped[0] == 0
    req = sync_request(2, 1, 2, current)
    stage = unmapped[2] + current[544:]
    expected = model(req, 32, stage)
    assert invoke(native, req, stage, 32, 32) == expected
    return {'owner_model_calls': count + 1, 'status': 'PASS'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protect', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(smoke(load(args.protect)), sort_keys=True))


if __name__ == '__main__':
    main()
