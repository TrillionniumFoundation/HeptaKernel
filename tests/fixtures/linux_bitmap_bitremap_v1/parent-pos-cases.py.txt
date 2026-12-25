#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Finite complete readonly captures; raw carriers, labels and duplicates retained."""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
ENTRIES = ("native_linux_bitmap_pos_to_ord32_v1", "native_linux_bitmap_pos_to_ord64_v1")
WIDTHS = (32, 64)
PLANNED_CASES = 5316


def patterned(length, seed):
    return bytes((seed + 37 * index + (index * index) % 251) & 255
                 for index in range(length))


def make_case(entry, label, length, raw_pos, raw_nbits, seed=85, fill=None, initial=None):
    data = (bytes(initial) if initial is not None else
            patterned(length, seed) if fill is None else bytes((fill,)) * length)
    if len(data) != length:
        raise ValueError("complete original capture length")
    return {"label": entry + "/" + label, "entry": entry,
            "arguments": (data, raw_pos, raw_nbits)}


def selected_cases():
    for entry, width in zip(ENTRIES, WIDTHS):
        unit = width // 8
        for length in (0, 1, 3, 4, 7, 8, 12, 16):
            for pos in (0, 1, 7, 8, 31, 32, 63, 64, 127, MASK32):
                for nbits in (0, 1, 7, 8, 31, 32, 33, 63, 64, 65, 128, 32768, 32769):
                    for fill in (0, 255):
                        yield make_case(entry, "grid/%d/%d/%d/%d" % (length, pos, nbits, fill),
                                        length, pos, nbits, fill=fill)
        for pos in range(128):
            one = (1 << pos).to_bytes(16, "little")
            prefix = ((1 << (pos + 1)) - 1).to_bytes(16, "little")
            yield make_case(entry, "onehot/%d" % pos, 16, pos, 128, initial=one)
            yield make_case(entry, "prefix/%d" % pos, 16, pos, 128, initial=prefix)
        for pos in (0, 1, 7, 8, 31, 32, 63, 64, 127):
            for high in (0, 1 << 32, 1 << 63, 0xffffffff00000000):
                yield make_case(entry, "raw-alias/%d/%d" % (pos, high),
                                16, high | pos, high | 128, fill=255)
        state = 0x8d12e73ba94560c1 ^ width
        for index in range(256):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK64
            length = state % 4100
            pos = (state >> 17) % 32772
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK64
            count = (state >> 9) % 32772
            raw_pos = (state & 0xffffffff00000000) | pos
            raw_nbits = ((state ^ 0xa5a5a5a500000000) & 0xffffffff00000000) | count
            yield make_case(entry, "lcg/%d" % index, length, raw_pos, raw_nbits, state & 255)
        boundary = (
            ("zero-empty", 0, 0, 0, 0),
            ("outside-empty", 0, 1, 1, 0),
            ("outside-full-u32", 0, MASK32, 32768, 0),
            ("outside-high-alias", 0, 0xffffffff00000001, 1, 0),
            ("zero-nbits-high", 0, 2, 0xffffffff00000000, 0),
            ("capture-cap-first", 4097, 0, 0, 255),
            ("nbits-cap", 0, 0, 32769, 0),
            ("invalid-both", 4097, 0, 32769, 255),
            ("target-clear-first", 8, 0, 32768, 0),
            ("target-clear-last", 4096, 32767, 32768, 0),
            ("maximum-rank", 4096, 32767, 32768, 255),
            ("maximum-clear-before-last", 4096, 32766, 32768, 0),
            ("logical-tail-ignored", 4096, 1, 2, 255),
            ("complete-capture-tail", 4096, 0, 1, 255),
            ("last-bit-exact-word", unit, width - 1, width, 255),
            ("outside-one-past-word", unit, width, width, 255),
            ("short-target-word", unit - 1, 0, 1, 255),
            ("halfword-profile", 4, 0, 1, 255),
            ("pos31-short64", 4, 31, 32, 255),
            ("pos32-next-word", 8, 32, 33, 255),
            ("pos63", 8, 63, 64, 255),
            ("all-zero-large", 4096, 4095, 8192, 0),
            ("raw-cap-alias", 8, 0, 0xffffffff00008001, 255),
            ("raw-max-pos", 8, MASK64, 1, 255),
            ("raw-max-count", 8, 0, MASK64, 255),
            ("short-valid-prefix-only", unit, 1, 32768, 255),
        )
        for label, length, pos, nbits, fill in boundary:
            yield make_case(entry, "boundary/" + label, length, pos, nbits, fill=fill)
        for _ in range(4):
            yield make_case(entry, "intentional-identical-duplicate", 16, 31, 128, fill=255)
