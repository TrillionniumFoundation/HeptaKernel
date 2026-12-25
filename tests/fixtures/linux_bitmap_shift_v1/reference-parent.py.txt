#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent full-integer model of bounded Linux bitmap_complement.

The model forms one mathematical integer from the complete source extent and
XORs its full-width mask. It does not mirror the HIA byte subtraction loop,
parse HIA, import its interpreter, or construct native code. Both profiles
normalize the unsigned-int count to low32 and retain all tail-word bits.
"""
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
MAX_CAPTURE_BYTES = 4096
MAX_BITS = 32768
ENTRIES = {
    "native_linux_bitmap_complement32_v1": 32,
    "native_linux_bitmap_complement64_v1": 64,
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


def expected(entry, *arguments):
    if type(entry) is not str or entry not in ENTRIES:
        raise ValueError("known bitmap-complement entry")
    if len(arguments) != 3:
        raise ValueError("captured source, independent destination, raw count")
    captured, initial, count = arguments
    captured, initial = byte_view(captured), byte_view(initial)
    count = raw_word(count) % (1 << 32)
    if len(initial) > MAX_CAPTURE_BYTES or len(captured) > MAX_CAPTURE_BYTES:
        return {"return": EINVAL, "output": initial, "required_bytes": None}
    if count == 0:
        return {"return": 0, "output": initial, "required_bytes": 0}
    if count > MAX_BITS:
        return {"return": EINVAL, "output": initial, "required_bytes": None}
    width = ENTRIES[entry]
    required = ((count + width - 1) // width) * (width // 8)
    if required > len(initial) or required > len(captured):
        return {"return": EINVAL, "output": initial, "required_bytes": None}
    word = int.from_bytes(captured[:required], "little")
    full_mask = (1 << (required * 8)) - 1
    prefix = (full_mask ^ word).to_bytes(required, "little")
    return {"return": 0, "output": prefix + initial[required:], "required_bytes": required}
