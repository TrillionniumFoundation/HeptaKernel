#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent whole-integer bitmap_bitremap model; no HIA, VM or native imports."""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = MASK64 - 21
EXPORTS = ("native_linux_bitmap_bitremap32_v1", "native_linux_bitmap_bitremap64_v1")
WIDTHS = dict(zip(EXPORTS, (32, 64)))
CAPTURE_CAP = 4096
BIT_CAP = 32768


def word(value, name):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("exact raw-u64 " + name)
    return value


def layout(entry, old_length, new_length, raw_oldbit, raw_bits):
    if type(entry) is not str or entry not in WIDTHS:
        raise ValueError("known bitmap-bitremap profile")
    if any(type(n) is not int or n < 0 for n in (old_length, new_length)):
        raise ValueError("two complete captured byte lengths")
    word(raw_oldbit, "oldbit")
    word(raw_bits, "bits")
    pos, count = raw_oldbit & MASK32, raw_bits & MASK32
    signed_pos = pos if pos < (1 << 31) else pos - (1 << 32)
    signed_count = count if count < (1 << 31) else count - (1 << 32)
    width = WIDTHS[entry]
    new_extent = ((count + width - 1) // width) * (width // 8)
    old_extent = ((pos // width) + 1) * (width // 8) if pos < count else 0
    facts = {"word_bits": width, "old_length": old_length, "new_length": new_length,
             "oldbit_low32": pos, "oldbit_signed32": signed_pos,
             "bits_low32": count, "bits_signed32": signed_count,
             "identity_u64": signed_pos & MASK64,
             "new_required_bytes": new_extent, "old_target_required_bytes": old_extent}
    for rejected, reason in (
        (old_length > CAPTURE_CAP, "old-capture-cap"),
        (new_length > CAPTURE_CAP, "new-capture-cap"),
        (not 0 <= signed_count <= BIT_CAP, "bits-domain"),
        (new_extent > new_length, "new-extent"),
    ):
        if rejected:
            return {**facts, "preflight_admitted": False, "preflight_reason": reason}
    return {**facts, "preflight_admitted": True, "preflight_reason": None}


def details(entry, old, new, raw_oldbit, raw_bits):
    if type(old) not in (bytes, bytearray) or type(new) not in (bytes, bytearray):
        raise ValueError("two complete readonly byte captures")
    old_original, new_original = bytes(old), bytes(new)
    facts = layout(entry, len(old_original), len(new_original), raw_oldbit, raw_bits)
    result = {**facts, "admitted": False, "reason": facts["preflight_reason"],
              "return": EINVAL, "old_after": old_original, "new_after": new_original,
              "weight_new": None, "rank_old": None, "selected_ordinal": None,
              "selected_bit": None, "semantic_phases": ()}
    if not facts["preflight_admitted"]:
        return result
    count, pos = facts["bits_low32"], facts["oldbit_low32"]
    new_value = int.from_bytes(new_original, "little")
    new_valid = new_value & ((1 << count) - 1)
    weight = new_valid.bit_count()
    result.update(weight_new=weight, semantic_phases=("weight-new", "position-old"))
    if pos >= count:
        result.update({"admitted": True, "reason": None, "rank_old": -1,
                       "return": facts["identity_u64"]})
        return result
    if facts["old_target_required_bytes"] > len(old_original):
        result.update(reason="old-target-extent")
        return result
    old_value = int.from_bytes(old_original, "little")
    if not ((old_value >> pos) & 1):
        result.update({"admitted": True, "reason": None, "rank_old": -1,
                       "return": facts["identity_u64"]})
        return result
    rank = (old_value & ((1 << pos) - 1)).bit_count()
    result.update(rank_old=rank,
                  semantic_phases=("weight-new", "position-old", "rank-old-prefix"))
    if weight == 0:
        result.update({"admitted": True, "reason": None, "return": facts["identity_u64"]})
        return result
    ordinal = rank % weight
    # This model uses whole integers and clear-lowest-bit selection; the HIA
    # implementation uses packed scalar group counts and a bounded byte rescan.
    selected = new_valid
    for _ in range(ordinal):
        selected &= selected - 1
    bit = (selected & -selected).bit_length() - 1
    if not 0 <= bit < count:
        raise AssertionError("stable new weight guarantees a present nth bit")
    result.update({"admitted": True, "reason": None, "return": bit,
                   "selected_ordinal": ordinal, "selected_bit": bit,
                   "semantic_phases": ("weight-new", "position-old", "rank-old-prefix", "select-new")})
    return result


def expected(entry, old, new, raw_oldbit, raw_bits):
    result = details(entry, old, new, raw_oldbit, raw_bits)
    return result["return"], result["old_after"], result["new_after"]
