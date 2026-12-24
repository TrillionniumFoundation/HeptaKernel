#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent per-bit oracle for the bounded Linux bitmap range contract.

The numeric profile selects Linux unsigned-long storage width. Linux's start
and nbits are unsigned int in both profiles, so both raw scalar words normalize
to their low 32 bits. This model never parses HIA or constructs word masks.
"""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
MAX_CAPTURE_BYTES = 4096
MAX_BITS = MAX_CAPTURE_BYTES * 8
ENTRIES = {
    "native_linux_bitmap_set32_v1": (32, False),
    "native_linux_bitmap_clear32_v1": (32, True),
    "native_linux_bitmap_set64_v1": (64, False),
    "native_linux_bitmap_clear64_v1": (64, True),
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


def expected(entry, initial_bitmap, raw_start, raw_count):
    if type(entry) is not str or entry not in ENTRIES:
        raise ValueError("known bitmap-range entry")
    width, clear = ENTRIES[entry]
    initial = byte_view(initial_bitmap)
    raw_start, raw_count = raw_word(raw_start), raw_word(raw_count)
    start, count = raw_start % (1 << 32), raw_count % (1 << 32)
    if len(initial) > MAX_CAPTURE_BYTES:
        return {"return": EINVAL, "output": initial}
    if count == 0:
        return {"return": 0, "output": initial}
    end = start + count
    if end > MAX_BITS or ((end + width - 1) // width) * (width // 8) > len(initial):
        return {"return": EINVAL, "output": initial}
    result = bytearray(initial)
    for bit in range(start, end):
        byte, position = divmod(bit, 8)
        old = (result[byte] // (2 ** position)) % 2
        wanted = 0 if clear else 1
        result[byte] += (wanted - old) * (2 ** position)
    return {"return": 0, "output": bytes(result)}
