#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent integer model of bounded Linux bitmap/arr32 conversion.

Input/output serialization is explicitly little endian for numeric u32 and
unsigned-long value profiles; this is not a claim about native C pointer ABI.
The 32-bit macros and the 64-bit conversion definitions are bound separately:
the array extent is ceil(nbits/32)*4 and the bitmap extent is ceil(nbits/W)*W/8.
Only the logical nbits survive; every remaining destination word bit is zero.
"""
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
MAX_CAPTURE_BYTES = 4096
MAX_BITS = 32768
ENTRIES = {
    "native_linux_bitmap_from_arr32_32_v1": (32, "from"),
    "native_linux_bitmap_to_arr32_32_v1": (32, "to"),
    "native_linux_bitmap_from_arr32_64_v1": (64, "from"),
    "native_linux_bitmap_to_arr32_64_v1": (64, "to"),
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
        raise ValueError("known bitmap-arr32 entry")
    if len(arguments) != 3:
        raise ValueError("captured source, independent output, and raw count")
    captured, initial, raw_count = arguments
    captured, initial = byte_view(captured), byte_view(initial)
    count = raw_word(raw_count) % (1 << 32)
    failure = {"return": EINVAL, "output": initial, "required_bytes": None,
               "input_required_bytes": None}
    if len(initial) > MAX_CAPTURE_BYTES or len(captured) > MAX_CAPTURE_BYTES:
        return failure
    if count == 0:
        return {"return": 0, "output": initial, "required_bytes": 0,
                "input_required_bytes": 0}
    if count > MAX_BITS:
        return failure
    width, direction = ENTRIES[entry]
    array_bytes = ((count + 31) // 32) * 4
    bitmap_bytes = ((count + width - 1) // width) * (width // 8)
    if direction == "from":
        input_bytes, output_bytes = array_bytes, bitmap_bytes
    else:
        input_bytes, output_bytes = bitmap_bytes, array_bytes
    if len(initial) < output_bytes or len(captured) < input_bytes:
        return failure
    value = int.from_bytes(captured[:input_bytes], "little") % (1 << count)
    result = value.to_bytes(output_bytes, "little") + initial[output_bytes:]
    return {"return": 0, "output": result, "required_bytes": output_bytes,
            "input_required_bytes": input_bytes}
