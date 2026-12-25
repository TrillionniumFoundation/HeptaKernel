#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent whole-buffer model of bounded Linux bitmap_zero/fill/copy.

The model uses mathematical division and immutable byte concatenation. It does
not parse HIA, interpret instructions, construct machine code, or import the VM.
Both numeric word profiles preserve Linux's unsigned-int low32 nbits parameter.
"""
MASK64 = (1 << 64) - 1
EINVAL = MASK64 - 21
MAX_CAPTURE_BYTES = 4096
MAX_BITS = 32768
ENTRIES = {
    "native_linux_bitmap_zero32_v1": (32, "zero"),
    "native_linux_bitmap_fill32_v1": (32, "fill"),
    "native_linux_bitmap_copy32_v1": (32, "copy"),
    "native_linux_bitmap_zero64_v1": (64, "zero"),
    "native_linux_bitmap_fill64_v1": (64, "fill"),
    "native_linux_bitmap_copy64_v1": (64, "copy"),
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
        raise ValueError("known bitmap-bulk entry")
    width, operation = ENTRIES[entry]
    if len(arguments) != (3 if operation == "copy" else 2):
        raise ValueError("complete operation-specific arguments")
    if operation == "copy":
        captured, initial, count = arguments
        captured = byte_view(captured)
    else:
        initial, count = arguments
        captured = b""
    initial, count = byte_view(initial), raw_word(count) % (1 << 32)
    if len(initial) > MAX_CAPTURE_BYTES or len(captured) > MAX_CAPTURE_BYTES:
        return {"return": EINVAL, "output": initial, "required_bytes": None}
    if count == 0:
        return {"return": 0, "output": initial, "required_bytes": 0}
    if count > MAX_BITS:
        return {"return": EINVAL, "output": initial, "required_bytes": None}
    required = ((count + width - 1) // width) * (width // 8)
    if required > len(initial) or (operation == "copy" and required > len(captured)):
        return {"return": EINVAL, "output": initial, "required_bytes": None}
    prefix = (captured[:required] if operation == "copy" else
              bytes((255 if operation == "fill" else 0,)) * required)
    return {"return": 0, "output": prefix + initial[required:], "required_bytes": required}
