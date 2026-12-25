#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Finite two-readonly-root captures; retain raw carriers, labels and duplicates."""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
ENTRIES = ("native_linux_bitmap_bitremap32_v1", "native_linux_bitmap_bitremap64_v1")
WIDTHS = (32, 64)
PLANNED_CASES = 4554


def patterned(length, seed):
    return bytes((seed + 37 * index + (index * index) % 251) & 255
                 for index in range(length))


def make_case(entry, label, old, new, raw_oldbit, raw_bits):
    if type(old) is not bytes or type(new) is not bytes:
        raise ValueError("two complete original bytes captures")
    return {"label": entry + "/" + label, "entry": entry,
            "arguments": (old, new, raw_oldbit, raw_bits)}


def selected_cases():
    for entry, width in zip(ENTRIES, WIDTHS):
        unit = width // 8
        for old_length, new_length in ((0, 0), (1, 1), (4, 4), (8, 8), (16, 16),
                                       (0, 8), (8, 0), (4, 8), (8, 4)):
            for count in (0, 1, 7, 8, 31, 32, 33, 64, 128):
                for pos in (0, 1, 7, 31, 63, MASK32):
                    for old_fill, new_fill in ((0, 0), (255, 0), (255, 255)):
                        yield make_case(entry, "grid/%d/%d/%d/%d/%d/%d" %
                                        (old_length, new_length, count, pos, old_fill, new_fill),
                                        bytes((old_fill,)) * old_length,
                                        bytes((new_fill,)) * new_length, pos, count)
        for pos in range(128):
            old = ((1 << (pos + 1)) - 1).to_bytes(16, "little")
            yield make_case(entry, "onehot-map/%d" % pos, old,
                            (1 << (127 - pos)).to_bytes(16, "little"), pos, 128)
            yield make_case(entry, "alternating-map/%d" % pos, old,
                            bytes((85,)) * 16, pos, 128)
        for pos in range(64):
            old = ((1 << (pos + 1)) - 1).to_bytes(8, "little")
            for weight in (1, 2, 3):
                new = sum(1 << bit for bit in (2, 6, 11)[:weight]).to_bytes(8, "little")
                yield make_case(entry, "modulo/%d/%d" % (pos, weight), old, new, pos, 64)
        for pos in (0, 1, 7, 31, 63, MASK32, 1 << 31, MASK32 - 21):
            for high in (0, 1 << 32, 1 << 63, 0xffffffff00000000):
                yield make_case(entry, "raw-alias/%d/%d" % (pos, high),
                                bytes((255,)) * 16, bytes((255,)) * 16,
                                high | pos, high | 128)
        for count in (1,7,8,9,31,32,33,63,64,65,127,128,129,1023,1024,1025,4095,4096,4097,8191,32759,32761,32767,32768):
            size = ((count + width - 1) // width) * unit
            old = bytes((255,)) * size
            tail_only = (((1 << (size * 8)) - 1) ^ ((1 << count) - 1)).to_bytes(size, "little")
            yield make_case(entry, "dense-tail/%d" % count, old, old, count - 1, count)
            yield make_case(entry, "padding-only/%d" % count, old, tail_only, count - 1, count)
        state = 0xd19c43a7e2b5680f ^ width
        for index in range(256):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK64
            old_length = state % 4099
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK64
            new_length = state % 4099
            count = min(new_length, 4096) * 8 if index % 4 == 0 else (state >> 9) % 32772
            pos = (state >> 27) % 32772
            raw_pos = (state & 0xffffffff00000000) | pos
            raw_bits = ((state ^ 0xa5a5a5a500000000) & 0xffffffff00000000) | count
            yield make_case(entry, "lcg/%d" % index, patterned(old_length, state & 255),
                            patterned(new_length, (state >> 8) & 255), raw_pos, raw_bits)
        for label, old_length, new_length, pos, count, old_fill, new_fill in (
        ("zero-empty-identity-minus22", 0, 0, 4294967274, 0, 0, 0),
        ("old-cap-before-zero", 4097, 0, 0, 0, 255, 0),
        ("new-cap-before-zero", 0, 4097, 0, 0, 0, 255),
        ("both-caps", 4097, 4097, 0, 0, 255, 255),
        ("new-short-word", unit, unit-1, 0, 1, 255, 255),
        ("old-short-word", unit-1, unit, 0, 1, 255, 255),
        ("old-empty-outside", 0, unit, 1, 1, 0, 255),
        ("old-empty-negative", 0, unit, 4294967295, 1, 0, 255),
        ("old-empty-new-weight-zero", 0, unit, 0, 1, 0, 0),
        ("new-empty-old-outside", 0, 0, 1, 1, 0, 0),
        ("negative-count", 8, 8, 0, 4294967295, 255, 255),
        ("count-cap", 4096, 4096, 0, 32769, 255, 255),
        ("high-count-cap", 4096, 4096, 0, 18446744069414617089, 255, 255),
        ("maximum-instructions", 4096, 4096, 32766, 32767, 255, 255),
        ("maximum-full", 4096, 4096, 32767, 32768, 255, 255),
        ("weight-zero-full-old-rank", 4096, 4096, 32766, 32767, 255, 0),
        ("target-clear-full-new-weight", 4096, 4096, 32766, 32767, 0, 255),
        ("old-short-prefix-only", unit, 4096, 1, 32768, 255, 255),
        ("zero-empty-negative", 0, 0, 2147483648, 0, 0, 0),
        ("late-short-old-target", 4095, 4096, 32767, 32768, 255, 255),
        ("old-capture-cap", 4097, 4096, 0, 1, 255, 255),
        ("new-capture-cap", 4096, 4097, 0, 1, 255, 255),
        ("whole-tail-padding", 4096, 4096, 0, 1, 255, 255),
        ("maximum-raw-scalars", 8, 8, 18446744073709551615, 18446744073709551615, 255, 255),
        ):
            yield make_case(entry, "boundary/" + label, bytes((old_fill,)) * old_length,
                            bytes((new_fill,)) * new_length, pos, count)
        for length in (0, 1, 4, 8, 16, 128, 4096):
            shared = patterned(length, 119)
            count = min(length * 8, 32768)
            yield make_case(entry, "identical-readonly/%d" % length,
                            shared, shared, max(0, count - 1), count)
        for _ in range(4):
            yield make_case(entry, "intentional-identical-duplicate",
                            bytes((255,)) * 16, bytes((85,)) * 16, 31, 128)
