#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent live-word Linux bitmap_onto model; no HIA or VM import."""
MASK64 = (1 << 64) - 1
EINVAL = (1 << 64) - 22


def onto_reference(arena, dst, orig, relative, raw_nbits, word_bits):
    if type(arena) not in (bytes, bytearray) or type(word_bits) is not int or word_bits not in (32, 64):
        raise ValueError("exact complete byte arena and numeric word profile")
    if any(type(value) is not int or value < 0 or value > MASK64
           for value in (dst, orig, relative, raw_nbits)):
        raise ValueError("four complete unsigned64 carriers, no bool/float")
    initial = bytes(arena)
    nbits = raw_nbits & 0xffffffff
    def result(status, after, path, extent=None, visits=0):
        return {"return": status, "after_hex": bytes(after).hex(), "path": path,
                "nbits": nbits, "extent": extent, "visits": visits}
    if len(initial) > 16384:
        return result(EINVAL, initial, "capture")
    if dst == orig:
        return result(0, initial, "exact-alias")
    if nbits == 0:
        return result(0, initial, "zero-count")
    if nbits > 32768:
        return result(EINVAL, initial, "count")
    unit = word_bits // 8
    extent = ((nbits + word_bits - 1) // word_bits) * unit
    for offset, path in ((dst, "destination"), (orig, "original"), (relative, "relative")):
        if offset > len(initial) or extent > len(initial) - offset:
            return result(EINVAL, initial, path)
    after = bytearray(initial)
    after[dst:dst + extent] = bytes(extent)
    def find_next(start):
        while start < nbits:
            word_start = (start // word_bits) * word_bits
            at = relative + word_start // 8
            value = int.from_bytes(after[at:at + unit], "little")
            value &= ((1 << word_bits) - 1) ^ ((1 << (start - word_start)) - 1)
            if value:
                return min(word_start + ((value & -value).bit_length() - 1), nbits)
            start = word_start + word_bits
        return nbits
    ordinal = 0
    position = find_next(0)
    while position < nbits:
        at = orig + (ordinal // word_bits) * unit
        value = int.from_bytes(after[at:at + unit], "little")
        if value & (1 << (ordinal % word_bits)):
            at = dst + (position // word_bits) * unit
            value = int.from_bytes(after[at:at + unit], "little")
            value |= 1 << (position % word_bits)
            after[at:at + unit] = value.to_bytes(unit, "little")
        ordinal += 1
        position = find_next(position + 1)
    return result(0, after, "onto", extent, ordinal)
