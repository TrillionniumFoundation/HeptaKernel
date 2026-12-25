#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Finite raw-carrier corpus for bounded generic bitmap shift profiles."""
MASK64 = (1 << 64) - 1
ENTRIES = ("native_linux_bitmap_shift_left32_v1","native_linux_bitmap_shift_left64_v1","native_linux_bitmap_shift_right32_v1","native_linux_bitmap_shift_right64_v1",)
WIDTHS = (32, 64, 32, 64)
COUNTS = (0, 1, 7, 8, 31, 32, 33, 63, 64, 65)
LENGTHS = (0, 3, 4, 7, 8, 17)
SHIFTS = (0, 1, 7, 8, 31, 32, 63, 64, 127, 0xffffffff)
PLANNED_CASES = 6752


def patterned(length, seed):
    return bytes((seed + 37 * index) % 256 for index in range(length))


def selected_cases():
    for entry, width in zip(ENTRIES, WIDTHS):
        def make(label, shift, count, length, seed=85, source_length=None, source_byte=None):
            initial = bytearray(patterned(length, seed))
            source_size = length if source_length is None else source_length
            source = (patterned(source_size, seed ^ 165) if source_byte is None
                      else bytes((source_byte,)) * source_size)
            return {"label": entry + "/" + label, "entry": entry,
                    "arguments": (source, initial, shift, count)}

        for length in LENGTHS:
            for count in COUNTS:
                for shift in SHIFTS:
                    for seed in (0, 165):
                        yield make("grid/%d/%d/%d/%d" % (length, count, shift, seed),
                                   shift, count, length, seed)
        for count in (1, width - 1, width, width + 1, 2 * width - 1, 2 * width, 2 * width + 1):
            required = ((count + width - 1) // width) * (width // 8)
            for index, shift in enumerate((0, 1, width - 1, width, width + 1,
                                           required * 8 - 1, required * 8,
                                           required * 8 + width - 1, required * 8 + width)):
                for byte in (0, 128, 255):
                    yield make("word-edge/%d/%d/%d/%d" % (count, index, shift, byte),
                               shift, count, required + 3, source_byte=byte)
        for shift, count in ((0, 0), (1, 1), (width - 1, width + 1),
                             (width, 2 * width + 1), (width + 1, 2 * width), (0xffffffff, 1)):
            for high in (1, 0x7fffffff, 0xffffffff):
                for field in ("shift", "nbits", "both"):
                    raw_shift = shift | (high << 32) if field in ("shift", "both") else shift
                    raw_count = count | (high << 32) if field in ("nbits", "both") else count
                    yield make("alias/%d/%d/%d/%s" % (shift, count, high, field),
                               raw_shift, raw_count, 33)
        for length in (4095, 4096, 4097):
            for count in (0, 1, 32704, 32705, 32736, 32768, 32769):
                for shift in (0, 1, 7, 32768):
                    yield make("capacity/%d/%d/%d" % (length, count, shift), shift, count, length)
        for count in (32769, 65535, 0x7fffffff, 0xffffffdf, 0xffffffe0, 0xffffffff):
            for shift in (0, 1, MASK64):
                yield make("count-refusal/%d/%d" % (count, shift), shift, count, 24)
        for length in (0, 1, 3, 4, 7, 8, 9, 16, 17):
            for count in (0, 1, width, width + 1, 2 * width + 1):
                for shift in (0, 1, width):
                    yield make("source-extent/%d/%d/%d" % (length, count, shift),
                               shift, count, 32, source_length=length)
        for count in (0, 1, 1 << 32, 0xffffffff00000000):
            for shift in (0, MASK64):
                yield make("source-cap/%d/%d" % (count, shift), shift, count, 16, source_length=4097)
