# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic supplied-value cases; no expected result comes from HIA."""
from __future__ import annotations
from dataclasses import dataclass
from math import gcd

U64_MASK = (1 << 64) - 1
U32_MASK = (1 << 32) - 1
NSECS = "native_linux_jiffies64_to_nsecs_hz_v1"
MSECS = "native_linux_jiffies64_to_msecs_hz_v1"
EXPORTS = (NSECS, MSECS)
UNITS = {NSECS: 1_000_000_000, MSECS: 1_000}
PROFILES = (
    12, 13, 16, 17, 24, 25, 32, 60, 64, 72,
    100, 125, 128, 200, 250, 256, 300, 500, 512, 999,
    1000, 1001, 1024, 2000, 2500, 3072, 4096, 8192, 10000, 12287,
)
TICK_WORDS = (
    0, 1, 2, 3, 7, 8, 999, 1000,
    U32_MASK, 1 << 32, (1 << 63) - 1, 1 << 63,
    U64_MASK - 1, U64_MASK,
)


@dataclass(frozen=True)
class Case:
    name: str
    function: str
    raw_ticks: int
    raw_hz: int
    output_length: int = 8


def cases():
    rows = []
    for function in EXPORTS:
        for hz in PROFILES:
            for index, ticks in enumerate(TICK_WORDS):
                rows.append(Case(
                    f"grid/{function}/{hz}/{index}", function, ticks, hz))
        for hz in range(12, 12_288):
            rows.append(Case(
                f"all-profiles/{function}/{hz}", function, U64_MASK, hz))
        unit = UNITS[function]
        for hz in PROFILES:
            common = gcd(unit, hz)
            numerator = unit // common
            denominator = hz // common
            pivot = U64_MASK // numerator
            for delta in (-1, 0, 1, 2):
                ticks = pivot + delta
                if 0 <= ticks <= U64_MASK:
                    rows.append(Case(
                        f"reduced-multiply-wrap/{function}/{hz}/{delta}",
                        function, ticks, hz))
            for index, ticks in enumerate((
                    denominator - 1, denominator, denominator + 1,
                    2 * denominator - 1, 2 * denominator)):
                rows.append(Case(
                    f"reduced-denominator/{function}/{hz}/{index}",
                    function, ticks, hz))
        for hz in (12, 13, 125, 1000, 2000, 12287):
            for upper in (1, 0x80000000, U32_MASK):
                for index, ticks in enumerate((1, U64_MASK)):
                    rows.append(Case(
                        f"profile-alias/{function}/{hz}/{upper}/{index}",
                        function, ticks, (upper << 32) | hz))
        for index, hz in enumerate((
                0, 1, 11, 12288, 65535, U32_MASK, 1 << 32,
                (1 << 32) | 11, (1 << 32) | 12288, U64_MASK)):
            rows.append(Case(
                f"invalid-profile/{function}/{index}",
                function, U64_MASK, hz))
        for length in (0, 1, 2, 7, 9, 15, 16, 17, 31, 64):
            for hz in (0, 13, 1000, U64_MASK):
                rows.append(Case(
                    f"shape-first/{function}/{length}/{hz}",
                    function, U64_MASK, hz, length))
    seed = 0x726A3195D84C0EB7
    for index in range(1024):
        seed = (seed * 6364136223846793005 + 1442695040888963407) & U64_MASK
        ticks = seed
        seed = (seed * 6364136223846793005 + 1442695040888963407) & U64_MASK
        hz = 12 + seed % 12276
        rows.append(Case(
            f"seeded/{index}", EXPORTS[index & 1], ticks, hz))
    names = [case.name for case in rows]
    if len(names) != len(set(names)):
        raise ValueError("case identities must be unique")
    return tuple(rows)
