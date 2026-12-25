#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Whole-integer bitmap_pos_to_ord oracle; no HIA, VM or native imports."""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
NOT_SET = MASK64
EXPORTS = ("native_linux_bitmap_pos_to_ord32_v1", "native_linux_bitmap_pos_to_ord64_v1")
WIDTHS = dict(zip(EXPORTS, (32, 64)))
CAPTURE_CAP = 4096
BIT_CAP = 32768


def word(value, name):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("exact raw-u64 " + name)
    return value


def layout(entry, captured_length, raw_pos, raw_nbits):
    if type(entry) is not str or entry not in WIDTHS:
        raise ValueError("known bitmap-pos-to-ord profile")
    if type(captured_length) is not int or captured_length < 0:
        raise ValueError("complete captured byte length")
    word(raw_pos, "pos")
    word(raw_nbits, "nbits")
    width = WIDTHS[entry]
    pos, nbits = raw_pos & MASK32, raw_nbits & MASK32
    first = (pos // width) * (width // 8)
    required = first + width // 8
    facts = {"word_bits": width, "word_bytes": width // 8,
             "captured_length": captured_length, "pos": pos, "nbits": nbits,
             "target_word_begin": first, "target_word_end": required}
    if captured_length > CAPTURE_CAP:
        return {**facts, "admitted": False, "reason": "capture-cap",
                "path": "refusal", "required_bytes": 0}
    if nbits > BIT_CAP:
        return {**facts, "admitted": False, "reason": "nbits-cap",
                "path": "refusal", "required_bytes": 0}
    if pos >= nbits:
        return {**facts, "admitted": True, "reason": None,
                "path": "pos-outside", "required_bytes": 0}
    if required > captured_length:
        return {**facts, "admitted": False, "reason": "target-word-extent",
                "path": "refusal", "required_bytes": required}
    return {**facts, "admitted": True, "reason": None,
            "path": "target-word", "required_bytes": required}


def expected(entry, data, raw_pos, raw_nbits):
    if type(data) not in (bytes, bytearray):
        raise ValueError("complete readonly byte capture")
    original = bytes(data)
    facts = layout(entry, len(original), raw_pos, raw_nbits)
    if not facts["admitted"]:
        return EINVAL, original
    if facts["path"] == "pos-outside":
        return NOT_SET, original
    pos = facts["pos"]
    bitmap = int.from_bytes(original, "little")
    if not ((bitmap >> pos) & 1):
        return NOT_SET, original
    rank = (bitmap & ((1 << pos) - 1)).bit_count()
    return rank, original
