#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent integer model of bounded Linux bitmap_weight_and.

One captured readonly arena represents the two const source pointers. Decode
complete little-endian words, intersect unbounded integers, then mask the logical
domain once. No HIA, interpreter, generated author, compiler, or native imports.
"""
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
MAX_BITMAP_BYTES = 4096
MAX_PAIR_BYTES = 8192
MAX_BITS = 32768
ENTRIES = {
    "native_linux_bitmap_weight_and32_v1": (32, "weight_and"),
    "native_linux_bitmap_weight_and64_v1": (64, "weight_and"),
}


def raw_word(value):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("raw u64 must be an exact integer")
    return value


def byte_view(value):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("resident bytes-like view")
    view = memoryview(value)
    if view.ndim != 1 or view.format != "B" or not view.c_contiguous:
        raise ValueError("one-dimensional contiguous byte view")
    return bytes(view)


def expected(entry, captured, raw_nbits, raw_right_offset=None):
    if type(entry) is not str or entry not in ENTRIES:
        raise ValueError("known bitmap-weight-and entry")
    width, operation = ENTRIES[entry]
    data = byte_view(captured)
    count = raw_word(raw_nbits) % (1 << 32)
    right = raw_word(raw_right_offset)
    refusal = {"return": EINVAL, "input": data, "required_bytes": None}
    if len(data) > MAX_PAIR_BYTES:
        return refusal
    if count == 0:
        return {"return": 0, "input": data, "required_bytes": 0}
    if count > MAX_BITS:
        return refusal
    required = ((count + width - 1) // width) * (width // 8)
    if required > len(data):
        return refusal
    if right > len(data) or right + required > len(data):
        return refusal
    left = int.from_bytes(data[:required], "little")
    other = int.from_bytes(data[right:right + required], "little")
    result = ((left & other) & ((1 << count) - 1)).bit_count()
    return {"return": result, "input": data, "required_bytes": required}
