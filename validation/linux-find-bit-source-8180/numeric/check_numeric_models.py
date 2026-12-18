#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent numeric checks for the fixed Linux LP64 bitmap-search contract.

This module does not import, parse or execute HIA and does not invoke a compiler.
The word-arithmetic model mirrors the documented mathematical operation sequence;
the oracle constructs the set of matching bit positions directly.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

MASK64 = (1 << 64) - 1
SOURCE_ID = {
    "bytes": 6205,
    "sha256": "1e6d28c33c3b5e7826b051529c14f6ca91a831bcd43948f513c8216a23d2d1c8",
    "git_blob": "e23078d8cf68932002bdc6d9ebf8673129fa2f88",
}


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def first_in_set(positions, size, offset):
    return next((position for position in positions if offset <= position < size), size)


def direct_positions(words, size, wanted):
    return tuple(position for position in range(size)
                 if ((words[position // 64] >> (position % 64)) & 1) == wanted)


def arithmetic_search(words, size, offset, wanted, reads=None):
    need(0 <= size <= MASK64 and 0 <= offset <= MASK64, "unsigned64 input")
    need(wanted in (0, 1), "bit kind")
    if offset >= size:
        return size
    index = offset >> 6
    mask = (MASK64 << (offset & 63)) & MASK64
    invert = MASK64 if wanted == 0 else 0
    while True:
        if reads is not None:
            reads.append(index)
        # The model deliberately raises IndexError for an unbacked word.
        # It does not silently replace the reference's wraparound continuation.
        word = words[index]
        need(0 <= word <= MASK64, "unsigned64 bitmap word")
        candidate = (word ^ invert) & mask
        if candidate:
            bit = 0
            while (candidate & 1) == 0:
                candidate >>= 1
                bit += 1
            position = (((index << 6) & MASK64) + bit) & MASK64
            return min(position, size)
        next_index = (index + 1) & MASK64
        next_base = (next_index << 6) & MASK64
        if next_base >= size:
            return size
        index, mask = next_index, MASK64


def bytes_to_words(raw):
    need(len(raw) % 8 == 0, "whole LP64 words")
    # Separate from the arithmetic model: byte contribution, not int.from_bytes.
    return tuple(sum(raw[at + byte] * 256 ** byte for byte in range(8))
                 for at in range(0, len(raw), 8))


def run():
    counts = {"exhaustive_16bit_searches": 0, "boundary_searches": 0,
              "random_searches": 0, "empty_no_read_searches": 0,
              "virtual_u64_boundary_searches": 0, "byte_decodings": 0,
              "negative_controls_rejected": 0}
    transcript = hashlib.sha256()
    cases = []

    def check(words, size, offset, wanted, category, expected=None):
        if expected is None:
            expected = first_in_set(direct_positions(words, size, wanted), size, offset)
        reads = []
        result = arithmetic_search(words, size, offset, wanted, reads)
        need(result == expected, "search/oracle disagreement")
        if offset >= size:
            need(reads == [], "empty range read a word")
        else:
            need(all(offset // 64 <= i < (size + 63) // 64 for i in reads),
                 "ordinary bounded search accessed outside logical words")
        counts[category] += 1
        transcript.update(("%d,%d,%d,%d,%s\n" %
                           (size, offset, wanted, result, ".".join(map(str, reads)))).encode())
        return result

    # Exhaust all low16 patterns; upper padding is intentionally nonzero and
    # unrelated to the low16 pattern. Every offset 0..16 and both bit kinds.
    for pattern in range(1 << 16):
        words = (0xA55AA55AA55A0000 | pattern,)
        ones = tuple(bit for bit in range(16) if pattern & (1 << bit))
        zeros = tuple(bit for bit in range(16) if not pattern & (1 << bit))
        for offset in range(17):
            for wanted, positions in ((1, ones), (0, zeros)):
                expected = first_in_set(positions, 16, offset)
                result = arithmetic_search(words, 16, offset, wanted)
                need(result == expected, "exhaustive16 mismatch")
                counts["exhaustive_16bit_searches"] += 1
                transcript.update(result.to_bytes(2, "little"))

    sizes = (0, 1, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 129, 191, 192, 193)
    for size in sizes:
        length = (size + 63) // 64
        patterns = [
            tuple(0 for _ in range(length)),
            tuple(MASK64 for _ in range(length)),
            tuple(0xAAAAAAAAAAAAAAAA for _ in range(length)),
            tuple(0x5555555555555555 for _ in range(length)),
        ]
        for position in {0, max(0, size - 1), size, length * 64 - 1, 63, 64, 127, 128}:
            if 0 <= position < length * 64:
                selected = [0] * length
                selected[position // 64] = 1 << (position & 63)
                patterns += [tuple(selected), tuple(MASK64 ^ word for word in selected)]
        offsets = sorted({0, 1, 7, 8, 31, 32, 63, 64, 65, max(0, size - 1),
                          size, size + 1, 1 << 63, MASK64})
        for words in patterns:
            for offset in offsets:
                for wanted in (0, 1):
                    check(words, size, offset, wanted, "boundary_searches")
        for words in patterns:
            raw = b"".join(word.to_bytes(8, "little") for word in words)
            need(bytes_to_words(raw) == words, "little-endian byte contributions")
            counts["byte_decodings"] += 1

    state = 0x2B37E8A94F1065C1
    def random_word():
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK64
        return state

    for case in range(4096):
        length = 1 + random_word() % 32
        words = tuple(random_word() for _ in range(length))
        size = 1 + random_word() % (length * 64)
        offsets = (0, random_word() % (size + 1), max(0, size - 1), size, MASK64)
        for offset in offsets:
            for wanted in (0, 1):
                check(words, size, offset, wanted, "random_searches")
        # Both first functions are the corresponding next function at offset0.
        for wanted in (0, 1):
            expected = first_in_set(direct_positions(words, size, wanted), size, 0)
            need(arithmetic_search(words, size, 0, wanted) == expected, "first/next0")

    class NoReads:
        def __getitem__(self, index):
            raise AssertionError("no-load guard was bypassed")

    for size, offset in ((0, 0), (0, MASK64), (1, 1), (63, 64),
                         (64, 1 << 63), (1 << 63, MASK64), (MASK64, MASK64)):
        for wanted in (0, 1):
            reads = []
            need(arithmetic_search(NoReads(), size, offset, wanted, reads) == size,
                 "empty/saturated result")
            need(not reads, "empty/saturated read")
            counts["empty_no_read_searches"] += 1

    class SingleVirtualWord:
        def __init__(self, index, value):
            self.index, self.value = index, value
        def __getitem__(self, index):
            if index != self.index:
                raise IndexError(index)
            return self.value

    for size, offset, value, wanted, expected in (
            (MASK64, MASK64 - 1, 1 << 62, 1, MASK64 - 1),
            (MASK64, MASK64 - 1, 1 << 63, 1, MASK64),
            (MASK64, MASK64 - 1, MASK64 ^ (1 << 62), 0, MASK64 - 1),
            (MASK64, MASK64 - 1, MASK64 ^ (1 << 63), 0, MASK64),
            (MASK64 - 63, MASK64 - 64, 0, 1, MASK64 - 63),
            (MASK64 - 63, MASK64 - 64, MASK64, 0, MASK64 - 63)):
        reads = []
        actual = arithmetic_search(SingleVirtualWord(offset >> 6, value),
                                   size, offset, wanted, reads)
        need(actual == expected and reads == [offset >> 6], "virtual high-u64 case")
        counts["virtual_u64_boundary_searches"] += 1
        cases.append({"size": size, "offset": offset, "wanted": wanted,
                      "word": value, "expected": expected, "reads": reads})

    # This is the original C macro's arithmetic boundary, not a valid-output test.
    # With size=ULONG_MAX and an all-zero last word, ((idx+1)*64) wraps to0.
    # A minimally backed bitmap has no following word: the C access is undefined
    # and a checked HIA view must trap. No total reference-result claim is made.
    reads = []
    try:
        arithmetic_search(SingleVirtualWord(MASK64 >> 6, 0), MASK64,
                          MASK64 - 1, 1, reads)
    except IndexError as exc:
        need(exc.args == (1 << 58,), "wrong reference wrap access")
        need(reads == [(1 << 58) - 1, 1 << 58], "reference wrap access trace")
        cases.append({"kind": "preserved_reference_wrap_boundary", "reads": reads,
                      "result": "unbacked-word rejection; no numeric PASS result"})
    else:
        raise AssertionError("silently totalized the upstream wrap boundary")

    # Independent, concrete bug witnesses. Every mutation differs from the
    # original set oracle; none changes or re-executes the HIA candidate.
    controls = [
        ("omit_start_mask", (1,), 64, 1, 1, 0),
        ("omit_tail_clamp", (1 << 63,), 1, 0, 1, 63),
        ("omit_zero_complement", (0,), 64, 0, 0, 64),
        ("skip_following_word", (0, 1), 65, 0, 1, 65),
        ("truncate_word_to_u32", (1 << 63,), 64, 0, 1, 64),
        ("decode_big_endian", (1,), 64, 0, 1, 56),
        ("exclusive_offset", (1 << 5,), 64, 5, 1, 64),
    ]
    for label, words, size, offset, wanted, wrong in controls:
        expected = first_in_set(direct_positions(words, size, wanted), size, offset)
        need(wrong != expected, "negative control survived: " + label)
        counts["negative_controls_rejected"] += 1
        cases.append({"negative_control": label, "size": size, "offset": offset,
                      "wanted": wanted, "oracle": expected, "mutated": wrong})
    # A signed offset guard would enter instead of returning size.
    signed_offset = (1 << 63) - (1 << 64)
    need(not (signed_offset >= 64) and ((1 << 63) >= 64), "signed-guard witness")
    counts["negative_controls_rejected"] += 1
    cases.append({"negative_control": "signed_offset_guard", "offset": 1 << 63,
                  "size": 64, "oracle": "return64 with no reads",
                  "mutated": "attempt word access"})

    return {
        "schema": "heptakernel.linux-find-bit-numeric-data-checks.v1",
        "status": "NUMERIC_MODELS_AND_NEGATIVE_CONTROLS_PASS",
        "source_reference": SOURCE_ID,
        "counts": counts,
        "deterministic_transcript_sha256": transcript.hexdigest(),
        "witnesses": cases,
        "scope": {
            "HIA_candidate_executed": False, "HIA_parsed_or_interpreted": False,
            "compiler_executed": False, "native_ABI_executed": False,
            "solver_executed_by_this_module": False,
            "finite_models_not_a_machine_code_proof": True,
        },
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
