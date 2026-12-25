#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Whole-integer bitmap_cut reference; no HIA parser, VM or native imports."""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
EXPORTS = ("native_linux_bitmap_cut32_v1", "native_linux_bitmap_cut64_v1")
WIDTHS = dict(zip(EXPORTS, (32, 64)))
ARENA_CAP = 8192
BIT_CAP = 32768


def word(value, name):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("exact raw-u64 " + name)
    return value


def pack_offsets(source_offset, destination_offset):
    if any(type(value) is not int or not 0 <= value <= MASK32
           for value in (source_offset, destination_offset)):
        raise ValueError("two exact unsigned 32-bit byte offsets")
    return source_offset | (destination_offset << 32)


def unpack_offsets(packed):
    word(packed, "packed offsets")
    return packed & MASK32, packed >> 32


def layout(entry, captured_length, packed, raw_first, raw_cut, raw_nbits):
    if type(entry) is not str or entry not in WIDTHS:
        raise ValueError("known bitmap-cut word profile")
    if type(captured_length) is not int or captured_length < 0:
        raise ValueError("complete captured byte length")
    word(packed, "packed offsets")
    word(raw_first, "first")
    word(raw_cut, "cut")
    word(raw_nbits, "nbits")
    width = WIDTHS[entry]
    source_offset, destination_offset = unpack_offsets(packed)
    first, cut, nbits = raw_first & MASK32, raw_cut & MASK32, raw_nbits & MASK32
    unit = width // 8
    required = ((nbits + width - 1) // width) * unit
    first_byte = (first // width) * unit
    remainder = first % width
    facts = {
        "word_bits": width, "word_bytes": unit, "captured_length": captured_length,
        "source_offset": source_offset, "destination_offset": destination_offset,
        "first": first, "cut": cut, "nbits": nbits,
        "required_bytes": required, "first_word_byte": first_byte,
        "first_remainder": remainder, "first_word_extent": first_byte + unit,
    }
    checks = (
        (captured_length <= ARENA_CAP, "arena-cap"),
        (nbits <= BIT_CAP, "nbits-cap"),
        (source_offset <= captured_length, "source-offset"),
        (destination_offset <= captured_length, "destination-offset"),
        (required <= captured_length - source_offset, "source-prefix"),
        (required <= captured_length - destination_offset, "destination-prefix"),
        (first_byte + unit <= captured_length - destination_offset, "destination-first-word"),
        (not remainder or first_byte + unit <= captured_length - source_offset, "source-keep-word"),
    )
    for valid, reason in checks:
        if not valid:
            return {**facts, "admitted": False, "reason": reason}
    return {**facts, "admitted": True, "reason": None}


def expected(entry, arena, packed, raw_first, raw_cut, raw_nbits):
    if type(arena) not in (bytes, bytearray):
        raise ValueError("complete byte capture")
    original = bytes(arena)
    facts = layout(entry, len(original), packed, raw_first, raw_cut, raw_nbits)
    if not facts["admitted"]:
        return EINVAL, original
    width, unit = facts["word_bits"], facts["word_bytes"]
    source_offset, destination_offset = facts["source_offset"], facts["destination_offset"]
    required, first_byte = facts["required_bytes"], facts["first_word_byte"]
    remainder, cut = facts["first_remainder"], facts["cut"]
    low_mask = (1 << remainder) - 1
    keep = (int.from_bytes(original[source_offset + first_byte:
                                    source_offset + first_byte + unit], "little") & low_mask
            if remainder else 0)
    result = bytearray(original)
    result[destination_offset:destination_offset + required] = original[
        source_offset:source_offset + required]
    if first_byte < required and cut:
        start, end = destination_offset + first_byte, destination_offset + required
        suffix = int.from_bytes(result[start:end], "little")
        shifted = suffix >> cut if cut < (end - start) * 8 else 0
        result[start:end] = shifted.to_bytes(end - start, "little")
    start = destination_offset + first_byte
    current = int.from_bytes(result[start:start + unit], "little")
    merged = (current & (((1 << width) - 1) ^ low_mask)) | keep
    result[start:start + unit] = merged.to_bytes(unit, "little")
    return 0, bytes(result)
