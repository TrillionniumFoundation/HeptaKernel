#!/usr/bin/env python3
"""Deterministic full-word inputs, with no expected-result oracle import."""
from dataclasses import dataclass
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
TIMESPEC = "native_linux_jiffies_to_timespec64_hz_v1"
CLOCK = "native_linux_jiffies_to_clock_t_hz_v1"
REVERSE = "native_linux_clock_t_to_jiffies_hz_v1"
CLOCK64 = "native_linux_jiffies_64_to_clock_t_hz_v1"
EXPORTS = (TIMESPEC, CLOCK, REVERSE, CLOCK64)
PROFILES = (12, 13, 16, 20, 24, 25, 32, 50, 60, 64, 99, 100, 101, 125,
            128, 200, 250, 256, 300, 333, 500, 1000, 1024, 2000, 4096,
            8192, 12287)


@dataclass(frozen=True)
class Case:
    name: str
    function: str
    raw_value: int
    raw_hz: int
    output_length: int


def cases():
    rows = []
    for entry_index, function in enumerate(EXPORTS):
        length = 16 if function == TIMESPEC else 8
        for hz in range(12, 12288):
            value = (0x9E3779B97F4A7C15 * hz + entry_index) & MASK
            rows.append(Case(f"all-profiles/{function}/{hz}",
                             function, value, hz, length))
        for hz in PROFILES:
            values = (0, 1, 2, 19, 20, 99, 100, 101, 999, 1000,
                      U32, 1 << 32, (1 << 32) + 1,
                      (1 << 63) - 1, 1 << 63, (1 << 63) + 1,
                      MASK - 2, MASK - 1, MASK)
            for index, value in enumerate(values):
                rows.append(Case(f"grid/{function}/{hz}/{index}",
                                 function, value, hz, length))
            tick = (1000000000 + hz // 2) // hz
            product_boundary = MASK // tick
            threshold = (MASK // (hz // 100) if hz % 100 == 0
                         else ((MASK // hz) * 100) & MASK)
            for boundary_name, center in (("product-wrap", product_boundary),
                                           ("reverse-threshold", threshold)):
                for delta in (-2, -1, 0, 1, 2):
                    value = center + delta
                    if 0 <= value <= MASK:
                        rows.append(Case(
                            f"{boundary_name}/{function}/{hz}/{delta}",
                            function, value, hz, length))
            for high in (1 << 32, 1 << 63, U32 << 32):
                for value in (1, 1 << 32, MASK):
                    rows.append(Case(f"profile-alias/{function}/{hz}/{high}/{value}",
                                     function, value, high | hz, length))
        for hz in (0, 1, 11, 12288, 12289, 1000000, U32):
            for high in (0, 1 << 32, 1 << 63):
                rows.append(Case(f"invalid-profile/{function}/{hz}/{high}",
                                 function, MASK, high | hz, length))
        for wrong in (0, 1, 7, 8, 9, 15, 16, 17, 4096):
            if wrong == length:
                continue
            for hz in (0, 13, (1 << 32) | 2000):
                rows.append(Case(f"shape-first/{function}/{wrong}/{hz}",
                                 function, MASK, hz, wrong))
        state = 0xD1B54A32D192ED03 ^ entry_index
        for index in range(128):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK
            value = state
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK
            hz = (state & ~U32) | (12 + state % 12276)
            rows.append(Case(f"seeded/{function}/{index}",
                             function, value, hz, length))
    return tuple(rows)
