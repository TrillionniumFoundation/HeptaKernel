#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Finite original corpus for four bounded bitmap/arr64 conversions."""
MASK64 = (1 << 64) - 1
ENTRIES = ("native_linux_bitmap_from_arr64_32_v1","native_linux_bitmap_to_arr64_32_v1","native_linux_bitmap_from_arr64_64_v1","native_linux_bitmap_to_arr64_64_v1",)
COUNTS = (0, 1, 7, 8, 31, 32, 33, 63, 64, 65, 127, 128, 129, 511, 512, 513)
LENGTHS = (0, 1, 3, 4, 7, 8, 9, 16, 17)
PLANNED_CASES = 2784


def patterned(length, seed):
    return bytes((seed + 37 * index) % 256 for index in range(length))


def selected_cases():
    for entry in ENTRIES:
        def make(label, count, source_length, output_length, seed=85):
            source = patterned(source_length, seed ^ 165)
            initial = bytearray(patterned(output_length, seed))
            return {"label": entry + "/" + label, "entry": entry,
                    "arguments": (source, initial, count)}

        for length in LENGTHS:
            for count in COUNTS:
                for seed in (0, 85, 255):
                    yield make("grid/%d/%d/%d" % (length, count, seed),
                               count, length, length, seed)
        for count in (0, 1, 31, 32, 33, 64, 65):
            for high in (1, 0x7fffffff, 0xffffffff):
                for source_length, output_length in ((0, 0), (4, 8), (8, 4), (16, 17)):
                    raw = (high << 32) | count
                    yield make("alias/%d/%d/%d/%d" % (count, high, source_length, output_length),
                               raw, source_length, output_length)
        for length in (4095, 4096, 4097):
            for count in (0, 1, 32736, 32737, 32768, 32769, 0x100000000):
                yield make("source-capacity/%d/%d" % (length, count), count, length, 4096)
                yield make("output-capacity/%d/%d" % (length, count), count, 4096, length)
        for count in (32769, 65535, 0x7fffffff, 0xffffffdf, 0xffffffe0, 0xffffffff):
            for length in (8, 4096):
                yield make("bounded-refusal/%d/%d" % (count, length), count, length, length)
        for length in (0, 1, 3, 4, 7, 8, 9, 16, 17):
            for count in (0, 1, 32, 33, 64, 65, 128):
                yield make("source-extent/%d/%d" % (length, count), count, length, 17)
                yield make("output-extent/%d/%d" % (length, count), count, 17, length)
