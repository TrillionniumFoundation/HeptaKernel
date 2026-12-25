#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Finite full-arena bitmap_cut cases; raw carriers, labels and duplicates retained."""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
ENTRIES = ("native_linux_bitmap_cut32_v1", "native_linux_bitmap_cut64_v1")
WIDTHS = (32, 64)
PLANNED_CASES = 4544


def patterned(length, seed):
    return bytes((seed + 37 * index + (index * index) % 251) & 255
                 for index in range(length))


def make_case(entry, label, length, source_offset, destination_offset,
              first, cut, nbits, seed=85, fill=None):
    if any(type(value) is not int or not 0 <= value <= MASK32
           for value in (source_offset, destination_offset)):
        raise ValueError("reversible two-u32 offset packing")
    packed = source_offset | (destination_offset << 32)
    initial = bytearray(patterned(length, seed) if fill is None else bytes((fill,)) * length)
    return {"label": entry + "/" + label, "entry": entry,
            "arguments": (initial, packed, first, cut, nbits)}


def selected_cases():
    for entry, width in zip(ENTRIES, WIDTHS):
        unit = width // 8
        for length in (0, 3, 4, 7, 8, 17):
            for count in (0, 1, width, width + 1):
                for first in (0, 1, width, width + 1):
                    for cut in (0, 1, 8, MASK32):
                        for source_offset, destination_offset in ((0, 0), (0, 1), (1, 0)):
                            yield make_case(entry, "grid/%d/%d/%d/%d/%d/%d" %
                                            (length, count, first, cut, source_offset, destination_offset),
                                            length, source_offset, destination_offset, first, cut, count)
        for count in (width - 1, width, width + 1, 2 * width + 1):
            required = ((count + width - 1) // width) * unit
            for displacement in (-9, -4, -1, 0, 1, 4, 9):
                for first in (0, 1, width - 1, width, width + 1, count + 3):
                    for cut in (0, 1, width + 1, MASK32):
                        yield make_case(entry, "overlap/%d/%d/%d/%d" %
                                        (count, displacement, first, cut),
                                        required + 48, 24, 24 + displacement, first, cut, count, 163)
        for index, (first, cut, count) in enumerate(((0, 0, 0), (1, 1, 1),
                                                    (width - 1, 7, width + 1),
                                                    (width + 1, width, 2 * width - 1),
                                                    (0, MASK32, width), (2 * width + 1, 1, 1))):
            for high in (1, 0x7fffffff, MASK32):
                for field in ("first", "cut", "nbits", "all"):
                    a = first | (high << 32) if field in ("first", "all") else first
                    b = cut | (high << 32) if field in ("cut", "all") else cut
                    c = count | (high << 32) if field in ("nbits", "all") else count
                    yield make_case(entry, "raw-alias/%d/%d/%s" % (index, high, field),
                                    72, 3, 11, a, b, c, 37)
        for byte in range(256):
            yield make_case(entry, "dirty-padded-tail/%d" % byte, 2 * unit + 3,
                            0, unit + 1, 0, 1, 1, fill=byte)
        boundary = (
            ("zero-no-arena", 0, 0, 0, 0, 0, 0),
            ("zero-source-one-past", 8, 8, 0, 0, MASK32, 0),
            ("zero-source-keep-missing", 8, 8, 0, 1, 0, 0),
            ("zero-destination-one-past", 8, 0, 8, 0, 0, 0),
            ("zero-destination-last-word", 64, 64, 64 - unit, 0, 0, 0),
            ("zero-needs-whole-word", unit - 1, 0, 0, 0, 0, 0),
            ("first-beyond-prefix", 64, 0, 24, 2 * width + 1, 1, 1),
            ("first-beyond-logical-tail", 64, 0, 16, width + 3, 1, width + 1),
            ("first-aligned-beyond-prefix", 64, 64, 0, width, MASK32, 0),
            ("source-prefix-short", unit, 1, 0, 0, 1, 1),
            ("destination-prefix-short", unit, 0, 1, 0, 1, 1),
            ("destination-first-short", 2 * unit, 0, unit, width, 0, 1),
            ("source-keep-short", 2 * unit, unit, 0, width + 1, 0, 1),
            ("source-keep-not-needed", 2 * unit, unit, 0, width, 0, 1),
            ("full-nbits", 4096, 0, 0, 0, 1, 32768),
            ("max-overlap-backward", 4097, 0, 1, 1, 1, 32768),
            ("max-overlap-forward", 4097, 1, 0, 1, 1, 32768),
            ("max-disjoint-backward", 8192, 0, 4096, 1, 1, 32768),
            ("max-disjoint-forward", 8192, 4096, 0, 1, 1, 32768),
            ("max-cut", 8192, 4096, 4096, 0, MASK32, 32768),
            ("first-after-prefix-extra-word", 8192, 0, 0, 32768, 1, 32768),
            ("first-at-arena-end", 8192, 0, 0, 65535, MASK32, 0),
            ("first-past-arena-end", 8192, 0, 0, 65536, 0, 0),
            ("first-full-u32", 64, 0, 0, MASK32, 0, 1),
            ("nbits-cap-refusal", 8192, 0, 0, 0, 0, 32769),
            ("arena-cap-before-zero", 8193, 0, 0, 0, 0, 0),
            ("source-offset-full-u32", 64, MASK32, 0, 0, 0, 0),
            ("destination-offset-full-u32", 64, 0, MASK32, 0, 0, 0),
            ("both-offsets-full-u32", 64, MASK32, MASK32, 0, 0, 0),
            ("nbits-zero-high-alias", 32, 0, 8, 1, 1, 0xffffffff00000000),
            ("cut-zero-high-alias", 32, 0, 8, 1, 0xffffffff00000000, 1),
            ("first-zero-high-alias", 32, 0, 8, 0xffffffff00000000, 1, 1),
        )
        for label, length, source_offset, destination_offset, first, cut, count in boundary:
            yield make_case(entry, "boundary/" + label, length, source_offset,
                            destination_offset, first, cut, count, 201)
        for count in (1, width + 1, 2 * width + 1):
            required = ((count + width - 1) // width) * unit
            for first in (0, 1, width - 1, width):
                suffix = max(0, required - (first // width) * unit) * 8
                for cut in (0, 7, 8, max(0, suffix - 1), suffix, suffix + 1, MASK32):
                    yield make_case(entry, "shift-boundary/%d/%d/%d" % (count, first, cut),
                                    48, 2, 5, first, cut, count, 19)
        for _ in range(4):
            yield make_case(entry, "intentional-identical-duplicate", 24, 0, 1, 1, 1, 33, 111)
