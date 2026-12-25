#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Finite deterministic readonly bitmap corpus; no model, HIA, or VM imports."""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
ENTRIES = (
    ("native_linux_bitmap_empty32_v1", 32, "empty", False),
    ("native_linux_bitmap_full32_v1", 32, "full", False),
    ("native_linux_bitmap_equal32_v1", 32, "equal", True),
    ("native_linux_bitmap_intersects32_v1", 32, "intersects", True),
    ("native_linux_bitmap_subset32_v1", 32, "subset", True),
    ("native_linux_bitmap_weight32_v1", 32, "weight", False),
    ("native_linux_bitmap_empty64_v1", 64, "empty", False),
    ("native_linux_bitmap_full64_v1", 64, "full", False),
    ("native_linux_bitmap_equal64_v1", 64, "equal", True),
    ("native_linux_bitmap_intersects64_v1", 64, "intersects", True),
    ("native_linux_bitmap_subset64_v1", 64, "subset", True),
    ("native_linux_bitmap_weight64_v1", 64, "weight", False),
)
COUNTS = (0, 1, 7, 8, 9, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257)
HIGH_WORDS = (0, 1 << 32, 1 << 63, MASK64 ^ MASK32)


def row(label, entry, data, count, right=None):
    arguments = (bytearray(data), count) if right is None else (bytearray(data), count, right)
    return {"label": label, "entry": entry, "arguments": arguments}


def selected_cases():
    for entry, width, operation, paired in ENTRIES:
        unit, prefix = width // 8, entry + "/"
        for octet in range(256):
            left = bytes([octet]) + bytes((i * 17 + 3) & 255 for i in range(2 * unit - 1))
            right_bytes = bytes([octet ^ 0xA5]) + left[1:]
            data = left + right_bytes if paired else left
            for count in (1, 8):
                yield row(prefix + "byte/%d/%d" % (octet, count), entry,
                          data, count, 2 * unit if paired else None)
        for count in COUNTS:
            required = ((count + width - 1) // width) * unit
            for delta in (-1, 0, 1):
                length = max(0, required + delta)
                for fill in (0, 255, 165):
                    left = bytes([fill]) * length
                    data = left + bytes([fill ^ 0x81]) * length if paired else left
                    yield row(prefix + "extent/%d/%d/%d" % (count, delta, fill),
                              entry, data, count, length if paired else None)
        alias_counts = (0, 1, width - 1, width, width + 1, 32768, 32769, MASK32)
        for count in alias_counts:
            for hi, high in enumerate(HIGH_WORDS):
                left = bytes((i * 29 + 150) & 255 for i in range(3 * unit + 1))
                data = left + left if paired else left
                yield row(prefix + "alias/%d/%d" % (count, hi), entry, data,
                          high | count, len(left) if paired else None)
        if paired:
            length = 3 * unit
            offsets = (0, 1, unit - 1, unit, 2 * unit, length, length + 1, 1 << 32, MASK64)
            for count in (0, 1, width, width + 1):
                for right in offsets:
                    for fill in (0, 255, 165):
                        yield row(prefix + "right/%d/%d/%d" % (count, right, fill),
                                  entry, bytes([fill]) * length, count, right)
        zero_lengths = (0, 1, unit - 1, unit, 4096, 4097) + ((8192, 8193) if paired else ())
        for li, length in enumerate(zero_lengths):
            for hi, high in enumerate(HIGH_WORDS):
                for right in ((0, MASK64) if paired else (None,)):
                    yield row(prefix + "zero/%d/%d/%s" % (li, hi, right), entry,
                              bytes([90]) * length, high, right)
        for count in (32761, 32767, 32768, 32769):
            for extra in (0, 1):
                left = bytes([165]) * 4096
                data = (left + left + b"\x3c" * extra) if paired else left + b"\x3c" * extra
                for right in ((4096, 4097) if paired else (None,)):
                    yield row(prefix + "max-extent/%d/%d/%s" % (count, extra, right),
                              entry, data, count, right)
        state = 0x243F6A8885A308D3 ^ width ^ len(operation)
        for index in range(128):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK64
            length = (state >> 48) % 129
            count = (state >> 17) % (1024 + width + 1)
            high = state & (MASK64 ^ MASK32)
            data = bytes(((state >> ((i % 8) * 8)) ^ (i * 37)) & 255 for i in range(length))
            right = ((state >> 32) % (length + 2)) if paired else None
            yield row(prefix + "seed/%d" % index, entry, data, high | count, right)
        for fill in (0, 255, 85, 170):
            left = bytes([fill]) * 4096
            data = left + bytes([fill ^ 0xA5]) * 4096 if paired else left
            for count in (32761, 32768):
                yield row(prefix + "maximum/%d/%d" % (fill, count),
                          entry, data, count, 4096 if paired else None)


def cloned_arguments(case):
    values = case["arguments"]
    return (bytearray(values[0]),) + values[1:]
