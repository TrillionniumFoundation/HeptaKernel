#!/usr/bin/env python3
"""Deterministic raw LP64 jiffies inputs; contains no expected-value oracle."""
from dataclasses import dataclass
from math import gcd

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
MSECS = "native_linux_jiffies_to_msecs_hz_v1"
USECS = "native_linux_jiffies_to_usecs_hz_v1"
NSECS = "native_linux_jiffies_to_nsecs_hz_v1"
EXPORTS = (MSECS, USECS, NSECS)
UNITS = {MSECS: 1000, USECS: 1000000, NSECS: 1000000}
PROFILES = (12, 13, 16, 24, 25, 50, 60, 64, 100, 125, 128, 200, 250,
            256, 300, 333, 500, 512, 1000, 1024, 2000, 2048, 2500, 3000,
            4096, 5000, 6000, 8192, 10000, 12287)


@dataclass(frozen=True)
class Case:
    name: str
    function: str
    raw_ticks: int
    raw_hz: int
    output_length: int = 8


def cases():
    result = []
    for function in EXPORTS:
        unit = UNITS[function]
        for hz in range(12, 12288):
            result.append(Case(f"all-profiles/{function}/{hz}", function, 1, hz))
        for hz in PROFILES:
            ticks_values = (0, 1, 2, hz - 1, hz, hz + 1, U32 - 1, U32,
                            U32 + 1, U32 + 2, (1 << 63) - 1, 1 << 63,
                            (1 << 63) + 1, 0x0102030405060708,
                            MASK - 2, MASK - 1, MASK)
            for index, ticks in enumerate(ticks_values):
                result.append(Case(f"grid/{function}/{hz}/{index}",
                                   function, ticks, hz))
            common = gcd(unit, hz)
            numerator, denominator = unit // common, hz // common
            centers = (("multiply-wrap", MASK // numerator),
                       ("narrow-wrap", ((1 << 32) * denominator) // numerator),
                       ("narrow-last", (U32 * denominator) // numerator))
            for label, center in centers:
                for delta in (-2, -1, 0, 1, 2):
                    ticks = center + delta
                    if 0 <= ticks <= MASK:
                        result.append(Case(
                            f"boundary/{function}/{hz}/{label}/{delta}",
                            function, ticks, hz))
            for high in (1 << 32, 1 << 63, U32 << 32):
                for ticks in (1, MASK):
                    result.append(Case(
                        f"profile-alias/{function}/{hz}/{high}/{ticks}",
                        function, ticks, high | hz))
        for hz in (0, 1, 11, 12288, 12289, 1000000, U32):
            for high in (0, 1 << 32, 1 << 63):
                result.append(Case(f"invalid-profile/{function}/{hz}/{high}",
                                   function, MASK, high | hz))
        for length in (0, 1, 7, 9, 16, 4096):
            for hz in (0, 13, (1 << 32) | 2000):
                result.append(Case(f"shape-first/{function}/{length}/{hz}",
                                   function, MASK, hz, length))
    for entry_index, function in enumerate(EXPORTS):
        state = 0x243F6A8885A308D3 ^ entry_index
        for index in range(256):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK
            ticks = state
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK
            hz = 12 + state % 12276
            raw_hz = ((state >> 32) << 32) | hz
            result.append(Case(f"seeded/{function}/{index}",
                               function, ticks, raw_hz))
    return tuple(result)
