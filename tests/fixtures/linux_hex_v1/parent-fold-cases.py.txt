#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Deterministic complete-arena Fold inputs; no reference/HIA/VM import."""
import json
from pathlib import Path

MASK64 = (1 << 64) - 1
ENTRIES = (("native_linux_bitmap_fold32_v1", 32), ("native_linux_bitmap_fold64_v1", 64))
PLAN = Path(__file__).resolve().parent / "fixtures/linux_bitmap_fold_v1/case-plan.json"


def row(label, entry, data, dst, orig, size, nbits):
    return {"label": label, "entry": entry,
            "arguments": (bytearray(data), dst, orig, size, nbits)}


def arrangement(kind, extent):
    if kind == "disjoint-forward":
        return extent + 3, 1, 2 * extent + 16
    if kind == "disjoint-reverse":
        return 1, extent + 3, 2 * extent + 16
    if kind == "overlap-forward":
        return 2, 1, extent + 16
    if kind == "overlap-reverse":
        return 1, 2, extent + 16
    if kind == "alias":
        return 1, 1, extent + 16
    raise ValueError("declared arrangement")


def selected_cases():
    plan = json.loads(PLAN.read_text(encoding="utf-8"))
    for entry, width in ENTRIES:
        unit = width // 8
        for nbits in plan["grid_counts"]:
            extent = ((nbits + width - 1) // width) * unit
            for size in plan["grid_sizes"]:
                for ai, kind in enumerate(plan["arrangements"]):
                    dst, orig, length = arrangement(kind, extent)
                    seed = (nbits * 11 + size * 17 + ai * 31 + width) & 255
                    data = bytes((i * 37 + seed) & 255 for i in range(length))
                    yield row("grid/%d/%d/%s" % (nbits, size, kind), entry,
                              data, dst, orig, size, nbits)
        for nbits in plan["feedback_counts"]:
            extent = ((nbits + width - 1) // width) * unit
            for size in plan["feedback_sizes"]:
                for distance in plan["feedback_byte_distances"]:
                    length = extent + distance + 3
                    data = bytearray(length)
                    for index in range(min(distance * 8, nbits)):
                        if (index * 13 + nbits + size + distance) % 11 in (0, 3):
                            data[1 + index // 8] |= 1 << (index & 7)
                    data[-1] = 0xA6
                    yield row("feedback/%d/%d/%d" % (nbits, size, distance), entry,
                              data, 1 + distance, 1, size, nbits)
        for length in plan["zero_lengths"]:
            for hi, high in enumerate(map(int, plan["high_words"])):
                for alias in (False, True):
                    yield row("zero/%d/%d/%d" % (length, hi, alias), entry,
                              bytes([90]) * length, MASK64, MASK64 if alias else 0,
                              MASK64, high)
        for hi, high in enumerate(map(int, plan["high_words"])):
            yield row("raw-size-count/%d" % hi, entry, bytes([165]) * 32,
                      16, 0, high | 7, high | 17)
            for offset in (1 << 32, (1 << 63) + 1, MASK64):
                yield row("raw-dst/%d/%d" % (hi, offset), entry, bytes([129]) * 32,
                          offset, 0, high | 7, high | 1)
                yield row("raw-orig/%d/%d" % (hi, offset), entry, bytes([129]) * 32,
                          0, offset, high | 7, high | 1)
        for nbits in plan["extent_counts"]:
            extent = ((nbits + width - 1) // width) * unit
            for delta in (-1, 0, 1):
                for destination_short in (False, True):
                    dst, orig = ((extent + 2, 0) if destination_short else (0, extent + 2))
                    length = 2 * extent + 2 + delta
                    yield row("extent/%d/%d/%d" % (nbits, delta, destination_short),
                              entry, bytes([255]) * length, dst, orig, 7, nbits)
        for nbits in (32769, 0xffffffff):
            for alias in (False, True):
                yield row("count-limit/%d/%d" % (nbits, alias), entry, bytes(32),
                          0, 0 if alias else 16, 1, nbits)
        for size in plan["maximum_sizes"]:
            for kind in plan["maximum_arrangements"]:
                dst, orig, length = arrangement(kind, 4096)
                if kind == "disjoint-forward":
                    dst, orig, length = 4096, 0, 8192
                yield row("maximum/%d/%s" % (size, kind), entry,
                          bytes([255]) * length, dst, orig, size, 32768)


def cloned_arguments(case):
    values = case["arguments"]
    return (bytearray(values[0]),) + values[1:]
