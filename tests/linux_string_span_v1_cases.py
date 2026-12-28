#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-sequence oracle and fixed catalogs for bounded Linux spans."""
from __future__ import annotations

import random

MASK = (1 << 64) - 1
INVALID = (-256) & MASK
SPAN_NAMES = ("strspn", "strcspn", "strpbrk")
SIGNATURES = {"memchr": [6, 1, 1], "strlen": [6], "strnchr": [6, 1, 1],
              "strspn": [6, 6], "strcspn": [6, 6], "strpbrk": [6, 6]}


def model(name, roots, args):
    source = roots[0]
    if name not in SPAN_NAMES:
        value, count = (0, MASK) if name == "strlen" else args
        target = value & 255
        for index, byte in enumerate(source[:count]):
            if byte == target:
                return index
            if name != "memchr" and byte == 0:
                return MASK
        return MASK if count <= len(source) else INVALID
    characters = roots[1]
    for index, byte in enumerate(source):
        if byte == 0:
            return MASK if name == "strpbrk" else index
        present = None
        for character in characters:
            if byte == character:
                present = True
                break
            if character == 0:
                present = False
                break
        if present is None:
            return INVALID
        if present != (name == "strspn"):
            return index
    return INVALID


def cases():
    rng = random.Random(0x4849415350414E)
    for byte in range(256):
        for source in (bytes(range(256)), bytes(range(1, 256)) + b"\0"):
            for count in sorted({0, 1, byte, byte + 1, 256, MASK}):
                for name in ("memchr", "strnchr"):
                    yield name, [source], [byte, count], False
        source = bytes([byte, byte, 0])
        for characters in (b"\0", bytes([byte, 0]), bytes([byte ^ 128, 0]), bytes([byte, 255, 0])):
            for name in SPAN_NAMES:
                yield name, [source, characters], [], False
    for value in (256, 257, 383, 511, (1 << 32) - 1, 1 << 32, 1 << 63, MASK):
        for source in (b"\0", b"abc", b"\x80\xff\0z", b"\0x"):
            for count in (0, 1, 3, 8, 1 << 32, 1 << 63, MASK):
                for name in ("memchr", "strnchr"):
                    yield name, [source], [value, count], False
    for length in range(33):
        for source in (b"" if not length else b"a" * length,
                       b"" if not length else b"a" * (length - 1) + b"\0",
                       b"\0" + b"b" * length):
            yield "strlen", [source], [], False
            for count in sorted({0, 1, length, length + 1}):
                for value in (0, ord("a"), ord("b")):
                    for name in ("memchr", "strnchr"):
                        yield name, [source], [value, count], False
            for characters in (b"", b"\0", b"a", b"a\0", b"z\0"):
                for name in SPAN_NAMES:
                    yield name, [source, characters], [], False
            for name in SPAN_NAMES:
                yield name, [source, source], [], True
    for _ in range(512):
        source = rng.randbytes(rng.randrange(257))
        characters = rng.randbytes(rng.randrange(33))
        if rng.randrange(2):
            source += b"\0"
        if rng.randrange(2):
            characters += b"\0"
        for name in SPAN_NAMES:
            yield name, [source, characters], [], False
        yield "strlen", [source], [], False
        for name in ("memchr", "strnchr"):
            yield name, [source], [rng.getrandbits(64), rng.choice((0, len(source), len(source) + 1, MASK))], False
    for length in (4095, 4096, 4097, 65536):
        for source in (b"a" * length, b"a" * (length - 1) + b"\0"):
            yield "strlen", [source], [], False
            for count in (length - 1, length, length + 1, MASK):
                for name in ("memchr", "strnchr"):
                    yield name, [source], [0, count], False
            for characters in (b"\0", b"a\0", b"z\0"):
                for name in SPAN_NAMES:
                    yield name, [source, characters], [], False


def protected_cases():
    for length in (0, 1, 7, 8, 15, 16, 4095, 4096, 4097):
        for source in (b"\x85" * length, b"\x85" * length + b"\0"):
            yield "strlen", [source], [], False
            for count in sorted({0, 1, len(source), len(source) + 1, MASK}):
                for name in ("memchr", "strnchr"):
                    for value in (0, 0x85, 0x185):
                        yield name, [source], [value, count], False
            for characters in (b"", b"\0", b"\x85\0", b"z\0"):
                for name in SPAN_NAMES:
                    yield name, [source, characters], [], False
            for name in SPAN_NAMES:
                yield name, [source, source], [], True


def pointer_cases():
    for name, signature in SIGNATURES.items():
        roots = sum(item == 6 for item in signature)
        scalars = [0] * sum(item == 1 for item in signature)
        for invalid in (1 << 63, MASK):
            for at in range(roots):
                lengths = [0] * roots
                lengths[at] = invalid
                yield name, lengths, scalars, INVALID
        yield name, [0] * roots, scalars, MASK if name in ("memchr", "strnchr") else INVALID
        if name in ("memchr", "strnchr"):
            yield name, [0], [0, 1], INVALID


CONTROLS = (
    ("wrong_character", '  converted:u8 = int.cast(value) {"mode":"wrap"}',
     '  converted:u8 = const() {"value":0}', "memchr", [b"a\0"], [ord("a"), 2]),
    ("nul_does_not_stop", "  ended:bool = bool.and(is_nul,may_stop)",
     "  ended:bool = compare.ne(terminal_index,terminal_index)", "strnchr", [b"\0x"], [ord("x"), 2]),
    ("inverted_span", "  continue_if_match:bool = compare.eq(matched_mode,matched_zero)",
     "  continue_if_match:bool = compare.ne(matched_mode,matched_zero)", "strspn", [b"aaa\0", b"a\0"], []),
    ("false_pbrk_match", '  missing_span:u64 = const() {"value":18446744073709551615}',
     '  missing_span:u64 = const() {"value":0}', "strpbrk", [b"\0", b"a\0"], []),
)
