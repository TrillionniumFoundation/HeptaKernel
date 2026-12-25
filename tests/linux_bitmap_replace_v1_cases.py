#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Finite bitmap_replace arenas; original offset words and raw count retained."""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
ENTRIES = ("native_linux_bitmap_replace32_v1", "native_linux_bitmap_replace64_v1")
WIDTHS = (32, 64)
PLANNED_CASES = 3328


def patterned(length, seed):
    return bytes((seed + 37 * index + (index * index) % 251) & 255
                 for index in range(length))


def make_case(entry, label, length, dst, old, new, mask, nbits, seed=85, mask_byte=None):
    if any(type(v) is not int or not 0 <= v <= MASK32 for v in (dst, old, new, mask)):
        raise ValueError("four reversible u32 offsets")
    if type(nbits) is not int or not 0 <= nbits <= MASK64:
        raise ValueError("complete raw-u64 count")
    arena = bytearray(patterned(length, seed))
    if mask_byte is not None:
        if type(mask_byte) is not int or not 0 <= mask_byte <= 255:
            raise ValueError("exact byte mask")
        for index in range(mask, min(length, mask + 16)):
            arena[index] = mask_byte
    return {"label": entry + "/" + label, "entry": entry,
            "arguments": (arena, dst | (old << 32), new | (mask << 32), nbits)}


def selected_cases():
    for entry, width in zip(ENTRIES, WIDTHS):
        unit = width // 8
        for length in (0, 1, 3, 4, 7, 8, 15, 16, 31, 32):
            for count in (0, 1, width - 1, width, width + 1, 2 * width):
                for index, offsets in enumerate(((0, 0, 0, 0), (0, 1, 2, 3),
                                                 (3, 2, 1, 0), (0, 8, 16, 24), (32, 0, 0, 0))):
                    yield make_case(entry, "grid/%d/%d/%d" % (length, count, index),
                                    length, *offsets, count)
        for count in (1, width + 1, 3 * width - 1):
            for old in (-9, -unit, -1, 0, 1, unit, 9):
                for new in (-9, -unit, -1, 0, 1, unit, 9):
                    for mask in (-9, -unit, -1, 0, 1, unit, 9):
                        yield make_case(entry, "overlap/%d/%d/%d/%d" % (count, old, new, mask),
                                        80, 24, 24 + old, 24 + new, 24 + mask, count, 163)
        for value in range(256):
            yield make_case(entry, "mask-byte/%d" % value, 96, 0, 24, 48, 72,
                            width + 1, 19, mask_byte=value)
        for count in (0, 1, width - 1, width, width + 1, 32768, 32769, MASK32):
            for high in (1, 0x7fffffff, MASK32):
                yield make_case(entry, "count-alias/%d/%d" % (count, high),
                                128, 3, 9, 17, 25, count | (high << 32), 37)
        boundary = (
            ("empty-all-offsets-ignored", 0, MASK32, MASK32, MASK32, MASK32, 0),
            ("zero-high-count", 3, MASK32, MASK32, MASK32, MASK32, 0xffffffff00000000),
            ("cap-before-zero", 16385, 0, 0, 0, 0, 0),
            ("maximum-disjoint", 16384, 0, 4096, 8192, 12288, 32768),
            ("maximum-overlap-feedback", 4097, 1, 0, 1, 0, 32768),
            ("maximum-exact-alias", 4096, 0, 0, 0, 0, 32768),
            ("count-cap", 16384, 0, 0, 0, 0, 32769),
            ("destination-offset", 64, MASK32, 0, 0, 0, 1),
            ("old-offset", 64, 0, MASK32, 0, 0, 1),
            ("new-offset", 64, 0, 0, MASK32, 0, 1),
            ("mask-offset", 64, 0, 0, 0, MASK32, 1),
            ("destination-prefix", 64, 65 - unit, 0, 0, 0, 1),
            ("old-prefix", 64, 0, 65 - unit, 0, 0, 1),
            ("new-prefix", 64, 0, 0, 65 - unit, 0, 1),
            ("mask-prefix", 64, 0, 0, 0, 65 - unit, 1),
            ("destination-one-past", 64, 64, 0, 0, 0, 1),
            ("old-one-past", 64, 0, 64, 0, 0, 1),
            ("new-one-past", 64, 0, 0, 64, 0, 1),
            ("mask-one-past", 64, 0, 0, 0, 64, 1),
            ("exact-prefix-ends", 4 * unit, 3 * unit, 2 * unit, unit, 0, 1),
            ("unaligned-prefix-ends", 4 * unit + 3, 3 * unit + 3, 2 * unit + 2, unit + 1, 0, 1),
        )
        for label, length, dst, old, new, mask, count in boundary:
            yield make_case(entry, "boundary/" + label, length, dst, old, new, mask, count, 201)
        for index in range(16):
            yield make_case(entry, "same-source/%d" % index, 64, index, 16, 16, 16,
                            width + 1, 7 + index)
        for index in range(18):
            yield make_case(entry, "word-feedback/%d" % index, 80,
                            16 + index % 3, 15 + index % 5, 32 + index % 7, 14 + index % 4,
                            2 * width + 1, 111 + index)
