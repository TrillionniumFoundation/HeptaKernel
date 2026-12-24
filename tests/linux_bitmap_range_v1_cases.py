#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Deterministic finite bitmap-range corpus; no model or HIA imports."""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
ENTRIES = (
    ("native_linux_bitmap_set32_v1", 32, False),
    ("native_linux_bitmap_clear32_v1", 32, True),
    ("native_linux_bitmap_set64_v1", 64, False),
    ("native_linux_bitmap_clear64_v1", 64, True),
)
ENDS = (1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65,
        95, 96, 97, 127, 128, 129, 255, 256, 257, 32767, 32768)
HIGH_WORDS = (0, 1 << 32, 1 << 63, MASK64 ^ MASK32)


def row(label, entry, initial, start, count):
    return {"label": label, "entry": entry,
            "arguments": (bytearray(initial), start, count)}


def selected_cases():
    for entry, width, clear in ENTRIES:
        unit = width // 8
        prefix = entry + "/"
        byte_ranges = ((0, 0), (0, 1), (0, 8), (1, 1), (1, 6),
                       (7, 1), (7, 2), (8, 1), (width - 1, 2))
        for octet in range(256):
            initial = bytes([octet]) + bytes((i * 53 + 17) & 255 for i in range(unit * 3 - 1))
            for index, (start, count) in enumerate(byte_ranges):
                yield row(prefix + "byte/%d/%d" % (octet, index), entry, initial, start, count)
        starts = (0, 1, 7, 8, width - 1, width, width + 1, 2 * width - 1, 2 * width)
        counts = (0, 1, 7, 8, width - 1, width, width + 1, 2 * width, 2 * width + 1)
        for fill in (0, 255, 165):
            for si, start in enumerate(starts):
                for ni, count in enumerate(counts):
                    yield row(prefix + "word/%d/%d/%d" % (fill, si, ni),
                              entry, bytes([fill]) * (unit * 5), start, count)
        for end in ENDS:
            needed = ((end + width - 1) // width) * unit
            for index, length in enumerate((needed - 1, needed, needed + 1)):
                initial = bytes((i * 73 + 17) & 255 for i in range(length))
                for variant, (start, count) in enumerate(((0, end), (end - 1, 1))):
                    yield row(prefix + "extent/%d/%d/%d" % (end, index, variant),
                              entry, initial, start, count)
        empty_starts = (0, 1, 32767, 32768, MASK32, MASK64, 1 << 32, 1 << 63)
        for si, start in enumerate(empty_starts):
            for ni, count in enumerate(HIGH_WORDS):
                for li, length in enumerate((0, 1, unit - 1, unit, 4096, 4097)):
                    yield row(prefix + "empty/%d/%d/%d" % (si, ni, li),
                              entry, bytes([90]) * length, start, count)
        alias_starts = (0, 1, width - 1, width, width + 1, 32767, 32768, MASK32)
        alias_counts = (0, 1, width, 32768, MASK32)
        initial = bytes((i * 29 + 150) & 255 for i in range(unit * 4 + 1))
        for si, start in enumerate(alias_starts):
            for ni, count in enumerate(alias_counts):
                for hi, high_start in enumerate(HIGH_WORDS):
                    for hj, high_count in enumerate(HIGH_WORDS):
                        yield row(prefix + "alias/%d/%d/%d/%d" % (si, ni, hi, hj),
                                  entry, initial, high_start | start, high_count | count)
        overflows = ((MASK32, 1), (MASK32, 2), (MASK32, 32768), (MASK32, MASK32),
                     (32768, 1), (1, 32768), (32767, 2), (1 << 31, 1 << 31))
        for ri, (start, count) in enumerate(overflows):
            for li, length in enumerate((0, unit, 4096)):
                yield row(prefix + "wide-end/%d/%d" % (ri, li),
                          entry, bytes([195]) * length, start, count)
        state = 0x85A308D3243F6A88 ^ width ^ int(clear)
        for index in range(512):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK64
            length = (state >> 48) % 129
            start = (state >> 16) % ((length + 8) * 8 + 1)
            count = (state >> 32) % (4 * width + 3)
            high_start = state & (MASK64 ^ MASK32)
            high_count = ((state << 17) & MASK64) & (MASK64 ^ MASK32)
            initial = bytes(((state >> ((i % 8) * 8)) ^ (i * 37)) & 255 for i in range(length))
            yield row(prefix + "seed/%d" % index, entry, initial,
                      high_start | start, high_count | count)
        for fill in (85, 170):
            for index, (start, count) in enumerate(((0, 32768), (0, 32767), (1, 32767),
                                                   (1, 32766), (32767, 1), (32760, 8),
                                                   (32768, 0), (32768, 1))):
                yield row(prefix + "maximum/%d/%d" % (fill, index),
                          entry, bytes([fill]) * 4096, start, count)


def cloned_arguments(case):
    bitmap, start, count = case["arguments"]
    return (bytearray(bitmap), start, count)
