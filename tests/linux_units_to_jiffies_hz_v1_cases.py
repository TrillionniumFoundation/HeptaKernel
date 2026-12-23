#!/usr/bin/env python3
"""Deterministic raw supplied-value inputs; no expected-result oracle import."""
from dataclasses import dataclass
from math import gcd

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
MAX_JIFFY_OFFSET = (1 << 62) - 2
MSECS = "native_linux_msecs_to_jiffies_hz_v1"
USECS = "native_linux_usecs_to_jiffies_hz_v1"
EXPORTS = (MSECS, USECS)
PROFILES = (12, 13, 16, 17, 24, 25, 50, 60, 64, 100, 125, 128, 200, 250,
            256, 300, 333, 500, 512, 1000, 1024, 1671, 2000, 2027, 2028,
            2048, 2182, 2500, 3000, 3027, 3347, 3848, 4054, 4096, 4292,
            4524, 5000, 6000, 7000, 8192, 9000, 10000, 11000, 12000, 12287)


@dataclass(frozen=True)
class Case:
    name: str
    function: str
    raw_units: int
    raw_hz: int
    output_length: int = 8


def cases():
    rows = []
    for function in EXPORTS:
        unit = 1000 if function == MSECS else 1000000
        for hz in range(12, 12288):
            rows.append(Case(f"all-profiles/{function}/{hz}", function, 1, hz))
            common = gcd(hz, unit)
            numerator, denominator = unit // common, hz // common
            product = (MAX_JIFFY_OFFSET * numerator) & MASK
            dividend = ((product + denominator - 1) & MASK
                        if function == MSECS else product)
            threshold = (dividend // denominator) & U32
            upper = (min((1 << 31) - 1, threshold) if hz > 1000
                     else (1 << 31) - 1) if function == MSECS else threshold
            rows.append(Case(f"all-profile-upper/{function}/{hz}",
                             function, upper, hz))
        for hz in PROFILES:
            values = (0, 1, 2, 99, 1000, 1000000, (1 << 31) - 2,
                      (1 << 31) - 1, 1 << 31, (1 << 31) + 1,
                      U32 - 1, U32, 1 << 32, (1 << 32) + 1,
                      1 << 63, (1 << 63) + 1, MASK)
            for index, value in enumerate(values):
                rows.append(Case(f"grid/{function}/{hz}/{index}",
                                 function, value, hz))
            # Select inputs around the narrowed reverse threshold; this
            # selection does not supply an expected forward result.
            common = gcd(hz, unit)
            numerator, denominator = unit // common, hz // common
            product = (MAX_JIFFY_OFFSET * numerator) & MASK
            dividend = ((product + denominator - 1) & MASK
                        if function == MSECS else product)
            center = (dividend // denominator) & U32
            for delta in (-2, -1, 0, 1, 2):
                value = center + delta
                if 0 <= value <= U32:
                    rows.append(Case(f"threshold/{function}/{hz}/{delta}",
                                     function, value, hz))
            for high in (1 << 32, 1 << 63, U32 << 32):
                for value in (1, (1 << 31) - 1, U32):
                    rows.append(Case(
                        f"raw-alias/{function}/{hz}/{high}/{value}",
                        function, high | value, high | hz))
        for hz in (0, 1, 11, 12288, 12289, 1000000, U32):
            for high in (0, 1 << 32, 1 << 63):
                rows.append(Case(f"invalid-profile/{function}/{hz}/{high}",
                                 function, MASK, high | hz))
        for length in (0, 1, 7, 9, 16, 4096):
            for hz in (0, 13, (1 << 32) | 2000):
                rows.append(Case(f"shape-first/{function}/{length}/{hz}",
                                 function, MASK, hz, length))
    witnesses = (
        (MSECS, 2147483647, 17), (MSECS, 1908874311, 45),
        (MSECS, 2147483647, 5000), (MSECS, 613566757, 7000),
        (MSECS, 1717986919, 10000), (MSECS, 1, 8192),
        (USECS, 2593429084, 1671), (USECS, 3369016280, 2027),
        (USECS, 3820571499, 2028), (USECS, 1263687901, 2182),
        (USECS, 2147483647, 3027), (USECS, 4080667463, 3347),
    )
    for index, (function, value, hz) in enumerate(witnesses):
        rows.append(Case(f"literal-boundary-input/{index}", function, value, hz))
    for entry_index, function in enumerate(EXPORTS):
        state = 0x9E3779B97F4A7C15 ^ entry_index
        for index in range(256):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK
            raw_units = state
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK
            raw_hz = (state & ~U32) | (12 + state % 12276)
            rows.append(Case(f"seeded/{function}/{index}",
                             function, raw_units, raw_hz))
    return tuple(rows)
