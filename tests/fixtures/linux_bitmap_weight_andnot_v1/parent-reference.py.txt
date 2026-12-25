#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent integer-set model of bounded Linux bitmap predicates/reductions.

This model decodes the captured bytes into unbounded Python integers, masks the
logical domain once, and uses integer equality/intersection/subset/population.
It imports no HIA, typed interpreter, generated author, compiler, or native code.
"""
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
MAX_BITMAP_BYTES = 4096
MAX_PAIR_BYTES = 8192
MAX_BITS = 32768
ENTRIES = {
    "native_linux_bitmap_empty32_v1": (32, "empty"),
    "native_linux_bitmap_full32_v1": (32, "full"),
    "native_linux_bitmap_equal32_v1": (32, "equal"),
    "native_linux_bitmap_intersects32_v1": (32, "intersects"),
    "native_linux_bitmap_subset32_v1": (32, "subset"),
    "native_linux_bitmap_weight32_v1": (32, "weight"),
    "native_linux_bitmap_empty64_v1": (64, "empty"),
    "native_linux_bitmap_full64_v1": (64, "full"),
    "native_linux_bitmap_equal64_v1": (64, "equal"),
    "native_linux_bitmap_intersects64_v1": (64, "intersects"),
    "native_linux_bitmap_subset64_v1": (64, "subset"),
    "native_linux_bitmap_weight64_v1": (64, "weight"),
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
        raise ValueError("known bitmap-predicates entry")
    width, operation = ENTRIES[entry]
    paired = operation in ("equal", "intersects", "subset")
    data, count = byte_view(captured), raw_word(raw_nbits) % (1 << 32)
    if paired:
        right = raw_word(raw_right_offset)
    elif raw_right_offset is not None:
        raise ValueError("unary entry has no right-offset argument")
    else:
        right = 0
    refusal = {"return": EINVAL, "input": data, "required_bytes": None}
    if len(data) > (MAX_PAIR_BYTES if paired else MAX_BITMAP_BYTES):
        return refusal
    if count == 0:
        result = int(operation in ("empty", "full", "equal", "subset"))
        return {"return": result, "input": data, "required_bytes": 0}
    if count > MAX_BITS:
        return refusal
    required = ((count + width - 1) // width) * (width // 8)
    if required > len(data):
        return refusal
    if paired and (right > len(data) or required > len(data) - right):
        return refusal
    mask = (1 << count) - 1
    left = int.from_bytes(data[:required], "little") & mask
    if paired:
        other = int.from_bytes(data[right:right + required], "little") & mask
    if operation == "empty":
        result = int(left == 0)
    elif operation == "full":
        result = int(left == mask)
    elif operation == "equal":
        result = int(left == other)
    elif operation == "intersects":
        result = int((left & other) != 0)
    elif operation == "subset":
        result = int((left | other) == other)
    else:
        result = left.bit_count()
    return {"return": result, "input": data, "required_bytes": required}
