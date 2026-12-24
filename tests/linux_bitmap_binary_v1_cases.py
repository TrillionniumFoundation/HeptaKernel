#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Finite complete-buffer corpus for eight captured bitmap binary profiles."""
MASK64 = (1 << 64) - 1
ENTRIES = ("native_linux_bitmap_and32_v1","native_linux_bitmap_or32_v1","native_linux_bitmap_xor32_v1","native_linux_bitmap_andnot32_v1","native_linux_bitmap_and64_v1","native_linux_bitmap_or64_v1","native_linux_bitmap_xor64_v1","native_linux_bitmap_andnot64_v1",)
COUNTS = (0, 1, 7, 8, 9, 31, 32, 33, 63, 64, 65, 127, 128, 129)
LENGTHS = (0, 1, 3, 4, 7, 8, 17, 64)
RIGHT_OFFSETS = (0, 1, 3, 4, 7, 8, 15, 16, 31, 32, 33, 64, 65,
                 1 << 32, 1 << 63, MASK64)
PLANNED_CASES = 4640


def patterned(length, seed):
    return bytes((seed + 37 * index) % 256 for index in range(length))


def selected_cases():
    for entry in ENTRIES:
        width = 32 if "32_v1" in entry else 64

        def make(label, count, pair_length, right, output_length, seed=85):
            pair = patterned(pair_length, seed)
            initial = bytearray(patterned(output_length, seed ^ 165))
            return {"label": entry + "/" + label, "entry": entry,
                    "arguments": (pair, count, right, initial)}

        for length in LENGTHS:
            for count in COUNTS:
                for seed in (0, 85, 255):
                    yield make("grid/%d/%d/%d" % (length, count, seed),
                               count, 2 * length, length, length, seed)
        for count in (0, 1, 7, 8, 31, 32, 33, 65):
            for high in (1, 0x7fffffff, 0xffffffff):
                for length in (0, 8, 16):
                    raw = (high << 32) | count
                    yield make("alias/%d/%d/%d" % (count, high, length),
                               raw, 2 * length, length, length)
        for right in RIGHT_OFFSETS:
            for count in (0, 1, 32, 33, 65):
                yield make("right/%d/%d" % (right, count), count, 64, right, 17)
        for pair_length in (8191, 8192, 8193):
            for output_length in (4095, 4096, 4097):
                for count in (0, 32736, 32768, 32769):
                    yield make("capacity/%d/%d/%d" % (pair_length, output_length, count),
                               count, pair_length, 4096, output_length)
        for count in (1, 31, 32, 33, 63, 64, 65, 127, 128, 129):
            required = ((count + width - 1) // width) * (width // 8)
            shapes = ((required - 1, 0, required), (required, 0, required),
                      (2 * required - 1, required, required),
                      (2 * required, required, required),
                      (2 * required + 5, required + 5, required + 3))
            for index, (pair_length, right, output_length) in enumerate(shapes):
                yield make("extent/%d/%d" % (count, index),
                           count, pair_length, right, output_length)
        for count in (32769, 65535, 0x7fffffff, 0xffffffdf, 0xffffffe0, 0xffffffff):
            yield make("bounded/%d" % count, count, 8192, 4096, 4096)
