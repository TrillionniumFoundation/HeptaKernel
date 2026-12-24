#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent bit-by-bit oracle for bounded pinned-Linux find-next-bit views.

This module never parses HIA, constructs a native word, computes ctz, or imports
the text interpreter. Captured bitmap bytes use least-significant-bit numbering.
"""
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
MAX_CAPTURE_BYTES = 4096
MAX_SEARCH_BITS = MAX_CAPTURE_BYTES * 8
ENTRIES = {
    "native_linux_find_next_bit32_v1": (32, False),
    "native_linux_find_next_zero_bit32_v1": (32, True),
    "native_linux_find_next_bit64_v1": (64, False),
    "native_linux_find_next_zero_bit64_v1": (64, True),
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


def expected(entry, captured, raw_size, raw_offset, initial_output):
    if type(entry) is not str or entry not in ENTRIES:
        raise ValueError("known find-bit entry")
    width, find_zero = ENTRIES[entry]
    captured = byte_view(captured)
    output = byte_view(initial_output)
    raw_size, raw_offset = raw_word(raw_size), raw_word(raw_offset)
    if len(output) != 8 or len(captured) > MAX_CAPTURE_BYTES:
        return {"return": EINVAL, "output": output, "position": None}
    modulus = 1 << width
    size, offset = raw_size % modulus, raw_offset % modulus
    if offset >= size:
        position = size
    else:
        if size > MAX_SEARCH_BITS:
            return {"return": EINVAL, "output": output, "position": None}
        whole_words = (size + width - 1) // width
        if len(captured) < whole_words * (width // 8):
            return {"return": EINVAL, "output": output, "position": None}
        position = size
        wanted = 0 if find_zero else 1
        for bit_number in range(offset, size):
            byte_number, bit_in_byte = divmod(bit_number, 8)
            value = (captured[byte_number] // (2 ** bit_in_byte)) % 2
            if value == wanted:
                position = bit_number
                break
    return {"return": 0, "output": position.to_bytes(8, "little"), "position": position}
