#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Finite original corpus for two bounded Linux bitmap complement profiles."""
MASK64 = (1 << 64) - 1
ENTRIES = ("native_linux_bitmap_complement32_v1","native_linux_bitmap_complement64_v1",)
COUNTS = (0, 1, 7, 8, 31, 32, 33, 63, 64, 65, 127, 128, 129, 511, 512, 513)
LENGTHS = (0, 1, 3, 4, 7, 8, 17, 64)
PLANNED_CASES = 1174


def patterned(length, seed):
    return bytes((seed + 37 * index) % 256 for index in range(length))


def selected_cases():
    for entry in ENTRIES:
        def make(label, count, length, seed=85, source_length=None, source_byte=None):
            initial = bytearray(patterned(length, seed))
            source_size = length if source_length is None else source_length
            source = (patterned(source_size, seed ^ 165) if source_byte is None
                      else bytes((source_byte,)) * source_size)
            return {"label": entry + "/" + label, "entry": entry,
                    "arguments": (source, initial, count)}

        for length in LENGTHS:
            for count in COUNTS:
                for seed in (0, 85, 255):
                    yield make("grid/%d/%d/%d" % (length, count, seed), count, length, seed)
        for count in (0, 1, 31, 32, 33, 64, 65):
            for high in (1, 0x7fffffff, 0xffffffff):
                for length in (0, 8, 16):
                    raw = (high << 32) | count
                    yield make("alias/%d/%d/%d" % (count, high, length), raw, length)
        for length in (4095, 4096, 4097):
            for count in (0, 1, 32704, 32705, 32736, 32768, 32769):
                yield make("capacity/%d/%d" % (length, count), count, length)
        for count in (32769, 65535, 0x7fffffff, 0xffffffdf, 0xffffffe0, 0xffffffff):
            for length in (8, 4096):
                yield make("bounded-refusal/%d/%d" % (count, length), count, length)
        for length in (0, 1, 3, 4, 7, 8, 9, 16, 17):
            for count in (0, 1, 32, 33, 64, 65, 128):
                yield make("source-extent/%d/%d" % (length, count), count, 17,
                           source_length=length)
        for count in (1, 31, 33, 63, 65):
            for source_byte in (0, 255, 128, 127):
                for seed in (0, 165):
                    yield make("unmasked-tail/%d/%d/%d" % (count, source_byte, seed),
                               count, 24, seed, source_byte=source_byte)
        for count in (0, 1, 1 << 32, 0xffffffff00000000):
            yield make("source-cap/%d" % count, count, 16, source_length=4097)
