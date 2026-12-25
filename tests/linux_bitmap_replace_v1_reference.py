#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Sequential whole-integer bitmap_replace reference; no HIA or native imports."""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
EXPORTS = ("native_linux_bitmap_replace32_v1", "native_linux_bitmap_replace64_v1")
WIDTHS = dict(zip(EXPORTS, (32, 64)))
ARENA_CAP = 16384
BIT_CAP = 32768
PREFIX_CAP = 4096


def word(value, name):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("exact raw-u64 " + name)
    return value


def pack_offsets(low, high):
    if any(type(value) is not int or not 0 <= value <= MASK32 for value in (low, high)):
        raise ValueError("two exact unsigned 32-bit byte offsets")
    return low | (high << 32)


def unpack_offsets(packed):
    word(packed, "packed offsets")
    return packed & MASK32, packed >> 32


def layout(entry, captured_length, packed_dst_old, packed_new_mask, raw_nbits):
    if type(entry) is not str or entry not in WIDTHS:
        raise ValueError("known bitmap-replace word profile")
    if type(captured_length) is not int or captured_length < 0:
        raise ValueError("complete captured byte length")
    word(packed_dst_old, "destination/old offsets")
    word(packed_new_mask, "new/mask offsets")
    word(raw_nbits, "nbits")
    width = WIDTHS[entry]
    unit = width // 8
    nbits = raw_nbits & MASK32
    dst, old = unpack_offsets(packed_dst_old)
    new, mask = unpack_offsets(packed_new_mask)
    required = ((nbits + width - 1) // width) * unit
    facts = {"word_bits": width, "word_bytes": unit, "captured_length": captured_length,
             "nbits": nbits, "required_bytes": required,
             "destination_offset": dst, "old_offset": old, "new_offset": new, "mask_offset": mask}
    if captured_length > ARENA_CAP:
        return {**facts, "admitted": False, "reason": "arena-cap"}
    if nbits == 0:
        return {**facts, "admitted": True, "reason": None}
    if nbits > BIT_CAP:
        return {**facts, "admitted": False, "reason": "nbits-cap"}
    for name, offset in (("destination", dst), ("old", old), ("new", new), ("mask", mask)):
        if offset > captured_length:
            return {**facts, "admitted": False, "reason": name + "-offset"}
        if required > captured_length - offset:
            return {**facts, "admitted": False, "reason": name + "-prefix"}
    if required > PREFIX_CAP:
        raise AssertionError("logical prefix follows the fixed bit cap")
    return {**facts, "admitted": True, "reason": None}


def expected(entry, arena, packed_dst_old, packed_new_mask, raw_nbits):
    if type(arena) not in (bytes, bytearray):
        raise ValueError("complete byte capture")
    original = bytes(arena)
    facts = layout(entry, len(original), packed_dst_old, packed_new_mask, raw_nbits)
    if not facts["admitted"]:
        return EINVAL, original
    result = bytearray(original)
    unit, required = facts["word_bytes"], facts["required_bytes"]
    dst, old, new, mask = (facts[name + "_offset"] for name in ("destination", "old", "new", "mask"))
    for relative in range(0, required, unit):
        old_word = int.from_bytes(result[old + relative:old + relative + unit], "little")
        new_word = int.from_bytes(result[new + relative:new + relative + unit], "little")
        mask_word = int.from_bytes(result[mask + relative:mask + relative + unit], "little")
        selected = old_word ^ ((old_word ^ new_word) & mask_word)
        result[dst + relative:dst + relative + unit] = selected.to_bytes(unit, "little")
    return 0, bytes(result)
