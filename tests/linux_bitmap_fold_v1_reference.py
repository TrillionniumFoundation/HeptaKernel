#!/usr/bin/env python3
"""Independent pinned-Linux bitmap_fold value model; no HIA or VM execution."""
MASK64 = (1 << 64) - 1
EINVAL = (1 << 64) - 22

def fold_reference(arena, dst, orig, raw_size, raw_nbits, word_bits):
    if type(arena) not in (bytes, bytearray) or type(word_bits) is not int or word_bits not in (32, 64):
        raise ValueError("exact captured byte arena and numeric word profile")
    if any(type(value) is not int or value < 0 or value > MASK64
           for value in (dst, orig, raw_size, raw_nbits)):
        raise ValueError("four complete unsigned64 carriers, no bool/float")
    initial = bytes(arena)
    size, nbits = raw_size & 0xffffffff, raw_nbits & 0xffffffff
    def result(status, after, path, extent=None):
        return {"return": status, "after_hex": bytes(after).hex(), "path": path,
                "size": size, "nbits": nbits, "extent": extent}
    if len(initial) > 8192:
        return result(EINVAL, initial, "capture")
    if dst == orig:
        return result(0, initial, "exact-alias")
    if nbits == 0:
        return result(0, initial, "zero-count")
    if nbits > 32768:
        return result(EINVAL, initial, "count")
    unit = word_bits // 8
    extent = ((nbits + word_bits - 1) // word_bits) * unit
    if dst > len(initial) or extent > len(initial) - dst:
        return result(EINVAL, initial, "destination")
    if orig > len(initial) or extent > len(initial) - orig:
        return result(EINVAL, initial, "source")
    # Work on a separate mathematical result. Invalid modulo must leave the caller's
    # original whole arena unchanged; this is an explicit wrapper safety extension.
    after = bytearray(initial)
    after[dst:dst + extent] = bytes(extent)
    def find_next(start):
        while start < nbits:
            word_start = (start // word_bits) * word_bits
            at = orig + (word_start // 8)
            value = int.from_bytes(after[at:at + unit], "little")
            value &= ((1 << word_bits) - 1) ^ ((1 << (start - word_start)) - 1)
            if value:
                found = word_start + ((value & -value).bit_length() - 1)
                return min(found, nbits)
            start = word_start + word_bits
        return nbits
    oldbit = find_next(0)
    if size == 0 and oldbit < nbits:
        return result(EINVAL, initial, "undefined-modulo")
    while oldbit < nbits:
        newbit = oldbit % size
        at = dst + (newbit // word_bits) * unit
        value = int.from_bytes(after[at:at + unit], "little")
        value |= 1 << (newbit % word_bits)
        after[at:at + unit] = value.to_bytes(unit, "little")
        oldbit = find_next(oldbit + 1)
    return result(0, after, "fold", extent)
