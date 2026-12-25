#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent complete-root integer model of bounded Linux bitmap_weight_andnot.

Both readonly views are decoded into Python integers; one logical-domain mask
and bit_count define the result. No HIA, VM, compiler or native code is imported.
"""
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
MAX_BITMAP_BYTES = 4096
MAX_PAIR_BYTES = 8192
MAX_BITS = 32768
ENTRIES = {"native_linux_bitmap_weight_andnot32_v1": 32,
           "native_linux_bitmap_weight_andnot64_v1": 64}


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


def expected(entry, captured, raw_nbits, raw_right_offset):
    if type(entry) is not str or entry not in ENTRIES:
        raise ValueError("known bitmap-weight-andnot entry")
    width = ENTRIES[entry]
    data, count = byte_view(captured), raw_word(raw_nbits) % (1 << 32)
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
    if right > len(data) or required > len(data) - right:
        return refusal
    mask = (1 << count) - 1
    left = int.from_bytes(data[:required], "little")
    other = int.from_bytes(data[right:right + required], "little")
    result = (left & ~other & mask).bit_count()
    return {"return": result, "input": data, "required_bytes": required}
