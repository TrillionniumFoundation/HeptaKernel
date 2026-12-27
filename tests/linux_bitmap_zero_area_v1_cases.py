#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent logical-bit oracle for the bounded Linux zero-area ABI."""
from __future__ import annotations
import random
import struct

U64 = (1 << 64) - 1
INVALID = (1 << 64) - 22
MAX_BITS = 65536
MAX_BYTES = MAX_BITS // 8
EXPORTS = {w: f"native_linux_bitmap_find_next_zero_area_off{w}_v1" for w in (32, 64)}

def request(size, start, nr, mask, offset):
    return struct.pack("<5Q", size, start, nr, mask, offset)

def packed(bits):
    output = bytearray((len(bits) + 7) // 8)
    for i, value in enumerate(bits):
        if value:
            output[i // 8] |= 1 << (i % 8)
    return bytes(output)

def admitted(width, captured, req, output):
    if len(output) != 8 or len(req) != 40 or len(captured) > MAX_BYTES:
        return None
    maximum = (1 << width) - 1
    size, start, nr, mask, offset = struct.unpack("<5Q", req)
    size, start, mask, offset = (v & maximum for v in (size, start, mask, offset))
    nr &= (1 << 32) - 1
    if size > MAX_BITS:
        return None
    if start >= size:
        return size, start, nr, mask, offset, ()
    if (mask == maximum or mask & (mask + 1)
            or size + mask + offset > maximum or size + mask + nr > maximum
            or len(captured) < (size + 7) // 8):
        return None
    bits = tuple(bool(captured[i // 8] & (1 << (i % 8))) for i in range(size))
    return size, start, nr, mask, offset, bits

def select_logical(size, start, nr, mask, offset, bits):
    """Use whole-range predicates; do not mirror the HIA backward-skip loop."""
    if start >= size:
        return size
    if nr == 0:
        # Upstream still starts by finding a clear bit for an empty interval.
        clear = next((i for i in range(start, size) if not bits[i]), None)
        if clear is None:
            return size
        first = ((clear + offset + mask) & ~mask) - offset
        return first if first <= size else size
    if nr > size:
        return size
    return next((i for i in range(start, size - nr + 1)
                 if (i + offset) & mask == 0 and not any(bits[i:i + nr])), size)

def model(width, captured, req, output):
    domain = admitted(width, captured, req, output)
    if domain is None:
        return INVALID, captured, req, output
    found = select_logical(*domain)
    return 0, captured, req, struct.pack("<Q", found)

def upstream_result(bits, start, nr, mask, offset, width):
    """Literal pinned algorithm for model-law checks, including preceding bits."""
    size = len(bits)
    while True:
        start = next((i for i in range(start, size) if not bits[i]), size)
        if start >= size:
            return size
        start = ((start + offset + mask) & ~mask) - offset
        end = start + nr
        if end > size:
            return size
        off = (start // width) * width
        i = next((i for i in range(end - 1, off - 1, -1) if bits[i]), end)
        if i >= end or i < start:
            return start
        start = i + 1

def cases():
    index = 0
    def item(width, group, captured, req, output=b"\xa5" * 8):
        nonlocal index
        row = dict(width=width, group=group, alignment=index % 8,
                   captured=captured, request=req, output=output)
        index += 1
        return row
    for width in (32, 64):
        maximum = (1 << width) - 1
        for size in range(7):
            for value in range(1 << size):
                bits = [bool(value & (1 << i)) for i in range(size)]
                data = packed(bits)
                for start in range(size + 2):
                    for nr in range(min(size, 3) + 2):
                        for mask, offset in ((0, 0), (1, 0), (3, 1)):
                            yield item(width, "small", data, request(size, start, nr, mask, offset))
        for size in (7, 8, 9, 31, 32, 33, 63, 64, 65, 127, 128, 129, 4095, 4096, 65535, 65536):
            patterns = (
                [False] * size, [True] * size,
                [i == 0 for i in range(size)], [i == size - 1 for i in range(size)],
                [i == size // 2 for i in range(size)], [i % 3 == 0 for i in range(size)],
            )
            for bits in patterns:
                data = packed(bits)
                values = ((0, 0, 0, 0), (0, 1, 0, 0), (0, 3, 3, 1),
                          (1, 2, 7, 3), (size - 1, 1, 0, 0),
                          (size, 1, maximum, maximum), (0, size, 0, 0),
                          (0, size + 1, 0, 0), (0, 1, (1 << min(width - 1, 40)) - 1, 0))
                for start, nr, mask, offset in values:
                    yield item(width, "boundary", data, request(size, start, nr, mask, offset))
        valid = request(17, 0, 3, 3, 1)
        captured = packed([False] * 17)
        for length in (0, 1, 7, 8, 16, 24, 32, 39, 41, 48):
            yield item(width, "request-shape", captured, (valid + bytes(48))[:length])
        for length in (0, 1, 7, 9, 16):
            yield item(width, "output-shape", captured, valid, bytes([0x96]) * length)
        for length in (0, 1, 2, 3, 4, 8191, 8192, 8193):
            yield item(width, "capture-shape", bytes(length), valid)
        for size in (65537, (1 << 32) - 1, 1 << 32, (1 << 32) + 17, U64):
            for start in (0, 17, U64):
                yield item(width, "normalization-size", captured, request(size, start, 1, 0, 0))
        for field in range(5):
            for value in (0, 1, (1 << 32) - 1, 1 << 32, (1 << 32) + 1, U64):
                values = [17, 0, 1, 3, 1]
                values[field] = value
                yield item(width, "normalization", captured, request(*values))
        for mask in (2, 4, 5, 6, 8, maximum, maximum - 1):
            yield item(width, "mask-refusal", captured, request(17, 0, 1, mask, 0))
        for mask in (0, 1, 3, (1 << (width - 1)) - 1):
            room = maximum - 17 - mask
            for offset in (0, max(0, room), min(U64, room + 1), maximum):
                for nr in (0, 1, (1 << 32) - 1):
                    yield item(width, "overflow-admission", captured, request(17, 0, nr, mask, offset))
        # Tail and unrelated capture bytes must not be counted as valid bits.
        for value in (0, 1, 0x80, 0xff):
            for size in (1, 7, 9, 17):
                data = bytes([value]) * ((size + 7) // 8) + b"\x69\x96"
                for start in (0, size - 1, size):
                    yield item(width, "padding", data, request(size, start, 1, 0, 0))
        rng = random.Random(0x5A03 + width)
        for _ in range(400):
            size = rng.choice((1, 7, 8, 31, 32, 33, 63, 64, 65, 127, 255, 1023, 4096))
            data = rng.randbytes((size + 7) // 8)
            start = rng.choice((0, rng.randrange(size + 2), size, U64))
            nr = rng.choice((0, 1, 2, 3, 7, size, size + 1))
            mask = (1 << rng.randrange(min(width, 41))) - 1
            offset = rng.choice((0, 1, rng.randrange(1 << 20), maximum))
            yield item(width, "random", data, request(size, start, nr, mask, offset))

def expected_record(index, item):
    code, captured, req, output = model(item["width"], item["captured"], item["request"], item["output"])
    before_roots = [item["captured"], item["request"], item["output"]]
    after_roots = [captured, req, output]
    before, after = [], []
    for n, (old, new) in enumerate(zip(before_roots, after_roots)):
        prefix = bytes([0x81 + n]) * (32 + item["alignment"])
        suffix = bytes([0xd1 + n]) * 32
        before.append((prefix + old + suffix).hex())
        after.append((prefix + new + suffix).hex())
    return dict(index=index, group=item["group"], width=item["width"], alignment=item["alignment"],
                lengths=list(map(len, before_roots)), result=code, before=before, after=after)
