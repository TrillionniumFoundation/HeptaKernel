#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent per-bit model for a bounded captured pair of Linux bitmaps.

The original unsigned-int nbits is normalized to low32 for both word profiles.
The pair container is a wrapper ABI, not the original C pointer ABI. Logical
left and right ranges may overlap inside the immutable capture. Output is a
separate full allocation. No HIA, VM, compiler, or native runner is imported.
"""
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
MAX_BITMAP_BYTES = 4096
MAX_PAIR_BYTES = 8192
MAX_BITS = 32768
ENTRIES = {
    "native_linux_bitmap_and32_v1": (32, "and"),
    "native_linux_bitmap_or32_v1": (32, "or"),
    "native_linux_bitmap_xor32_v1": (32, "xor"),
    "native_linux_bitmap_andnot32_v1": (32, "andnot"),
    "native_linux_bitmap_and64_v1": (64, "and"),
    "native_linux_bitmap_or64_v1": (64, "or"),
    "native_linux_bitmap_xor64_v1": (64, "xor"),
    "native_linux_bitmap_andnot64_v1": (64, "andnot"),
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


def expected(entry, captured_pair, raw_nbits, raw_right_offset, initial_destination):
    if type(entry) is not str or entry not in ENTRIES:
        raise ValueError("known bitmap-binary entry")
    width, operation = ENTRIES[entry]
    pair, initial = byte_view(captured_pair), byte_view(initial_destination)
    count, right = raw_word(raw_nbits) % (1 << 32), raw_word(raw_right_offset)
    refusal = {"return": EINVAL, "output": initial, "required_bytes": None}
    if len(initial) > MAX_BITMAP_BYTES or len(pair) > MAX_PAIR_BYTES:
        return refusal
    if count == 0:
        return {"return": 0, "output": initial, "required_bytes": 0}
    if count > MAX_BITS:
        return refusal
    required = ((count + width - 1) // width) * (width // 8)
    if required > len(initial) or required > len(pair):
        return refusal
    if right > len(pair) or required > len(pair) - right:
        return refusal
    output, any_set = bytearray(required), False
    for bit in range(required * 8):
        left_bit = (pair[bit // 8] // (2 ** (bit % 8))) % 2
        right_bit = (pair[right + bit // 8] // (2 ** (bit % 8))) % 2
        if operation == "and":
            value = int(left_bit == 1 and right_bit == 1 and bit < count)
        elif operation == "andnot":
            value = int(left_bit == 1 and right_bit == 0 and bit < count)
        elif operation == "or":
            value = int(left_bit == 1 or right_bit == 1)
        else:
            value = int(left_bit != right_bit)
        output[bit // 8] += value * (2 ** (bit % 8))
        any_set = any_set or value == 1
    result = int(any_set) if operation in ("and", "andnot") else 0
    return {"return": result, "output": bytes(output) + initial[required:],
            "required_bytes": required}
