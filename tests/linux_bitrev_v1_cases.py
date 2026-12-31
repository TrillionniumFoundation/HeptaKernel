#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bit-position oracle and fixed inputs independent of the HIA exchange network."""
from __future__ import annotations

import random

WIDTHS = {"8": 8, "16": 16, "32": 32, "8x4": 32}
MASK64 = (1 << 64) - 1


def expected(name, value):
    width = WIDTHS[name]
    result = 0
    for bit in range(width):
        destination = (bit // 8) * 8 + 7 - bit % 8 if name == "8x4" else width - 1 - bit
        if value & (1 << bit):
            result |= 1 << destination
    return result


def cases():
    for name in WIDTHS:
        width = WIDTHS[name]
        mask = (1 << width) - 1
        prefix = "bitrev" + name
        if name in ("8", "16"):
            for value in range(1 << width):
                yield dict(id=f"{prefix}/exhaustive/{value}", name=name,
                           family="exhaustive", value=value)
        if name == "8x4":
            for lane in range(4):
                for value in range(256):
                    yield dict(id=f"{prefix}/lane/{lane}/{value}", name=name,
                               family="byte-lanes", value=value << (8 * lane))
        for bit in range(64):
            for complement in (False, True):
                value = 1 << bit
                if complement:
                    value ^= MASK64
                yield dict(id=f"{prefix}/basis/{bit}/{int(complement)}", name=name,
                           family="basis-and-complements", value=value)
        lows = (0, 1, mask, mask - 1, mask // 3, (mask // 3) * 2, mask // 15,
                mask ^ (mask // 15), 0x01234567 & mask, 0xFEDCBA98 & mask)
        for low_index, low in enumerate(lows):
            for high_index, high in enumerate((0, 1 << width, MASK64 ^ mask,
                                               0x8000000000000000, 0xABCDEF9876543210 & ~mask)):
                yield dict(id=f"{prefix}/narrow/{low_index}/{high_index}", name=name,
                           family="raw-u64-narrowing", value=low | high)
        rng = random.Random(0xB17000 + width + (1000 if name == "8x4" else 0))
        for index in range(2048):
            yield dict(id=f"{prefix}/random/{index}", name=name,
                       family="deterministic-full-u64", value=rng.getrandbits(64))


def controls():
    return [
        dict(variant="bitrev8-skip-pairs", name="8", value=1),
        dict(variant="bitrev16-high-return", name="16", value=0),
        dict(variant="bitrev32-skip-halfwords", name="32", value=1),
        dict(variant="bitrev8x4-reverse-bytes", name="8x4", value=1),
    ]
