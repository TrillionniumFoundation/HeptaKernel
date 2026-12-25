#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent complete-integer model of bounded generic Linux bitmap shifts.

This model uses one arbitrary-width integer and a single mathematical shift;
it does not parse HIA, simulate its byte carry loop, or import its interpreter.
The generic left path retains padding bits in the final complete word. Right
shift masks the original integer to nbits before shifting. Constant-specialized
bitmap_shift_left is intentionally a separately documented upstream behavior.
"""
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
MAX_CAPTURE_BYTES = 4096
MAX_BITS = 32768
ENTRIES = {
    "native_linux_bitmap_shift_left32_v1": ("left", 32),
    "native_linux_bitmap_shift_left64_v1": ("left", 64),
    "native_linux_bitmap_shift_right32_v1": ("right", 32),
    "native_linux_bitmap_shift_right64_v1": ("right", 64),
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
        raise ValueError("known generic bitmap-shift entry")
    if len(arguments) != 4:
        raise ValueError("captured source, independent destination, raw shift, raw nbits")
    captured, initial, shift, count = arguments
    captured, initial = byte_view(captured), byte_view(initial)
    shift, count = raw_word(shift) % (1 << 32), raw_word(count) % (1 << 32)
    if len(initial) > MAX_CAPTURE_BYTES:
        return {"return": EINVAL, "output": initial, "required_bytes": None}
    if len(captured) > MAX_CAPTURE_BYTES:
        return {"return": EINVAL, "output": initial, "required_bytes": None}
    if count == 0:
        return {"return": 0, "output": initial, "required_bytes": 0}
    if count > MAX_BITS:
        return {"return": EINVAL, "output": initial, "required_bytes": None}
    operation, width = ENTRIES[entry]
    words = (count + width - 1) // width
    required = words * (width // 8)
    if required > len(initial) or required > len(captured):
        return {"return": EINVAL, "output": initial, "required_bytes": None}
    if shift // width > words:
        return {"return": EINVAL, "output": initial, "required_bytes": None}
    value = int.from_bytes(captured[:required], "little")
    if operation == "right":
        shifted = (value & ((1 << count) - 1)) >> shift
    else:
        shifted = (value << shift) & ((1 << (required * 8)) - 1)
    prefix = shifted.to_bytes(required, "little")
    return {"return": 0, "output": prefix + initial[required:], "required_bytes": required}
