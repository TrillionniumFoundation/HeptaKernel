#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Complete live-arena Onto cases; no reference, VM, HIA or runtime import."""
import json
from pathlib import Path

MASK64 = (1 << 64) - 1
ENTRIES = (("native_linux_bitmap_onto32_v1", 32), ("native_linux_bitmap_onto64_v1", 64))
PLAN = Path(__file__).resolve().parent / "fixtures/linux_bitmap_onto_v1/case-plan.json"


def row(label, entry, data, dst, orig, relative, nbits):
    return {"label": label, "entry": entry,
            "arguments": (bytearray(data), dst, orig, relative, nbits)}


def arrangement(kind, extent):
    gap = extent + 3
    offsets = {
        "disjoint": (2 * gap, 0, gap),
        "reverse": (0, 2 * gap, gap),
        "dst-orig": (1, 1, gap),
        "dst-relative": (1, gap, 1),
        "orig-relative": (gap, 1, 1),
        "triple": (1, 1, 1),
        "forward-both": (2, 0, 1),
        "reverse-both": (0, 2, 1),
        "dst-between": (1, 0, 2),
        "relative-forward": (2, 1, 0),
    }
    dst, orig, relative = offsets[kind]
    return dst, orig, relative, max(offsets[kind]) + extent + 4


def maximum_case(kind):
    data = bytearray(12288)
    data[:4096] = bytes([165]) * 4096
    if kind == "max-ir":
        data[4096:8192] = bytes(63 if j > 0 and j % 7 == 0 else 127 for j in range(4096))
    elif kind == "max-blocks":
        data[4096:8192] = bytes([1]) + bytes([255]) * 4095
    elif kind == "all-ones":
        data[4096:8192] = bytes([255]) * 4096
    elif kind != "all-zero":
        raise ValueError("declared maximum pattern")
    data[8192:] = bytes([90]) * 4096
    return data, 8192, 0, 4096, 32768


def selected_cases():
    plan = json.loads(PLAN.read_text(encoding="utf-8"))
    for entry, width in ENTRIES:
        unit = width // 8
        for nbits in plan["grid_counts"]:
            extent = ((nbits + width - 1) // width) * unit
            for ai, kind in enumerate(plan["arrangements"]):
                dst, orig, relative, length = arrangement(kind, extent)
                for pattern in plan["patterns"]:
                    seed = (nbits * 11 + ai * 31 + width) & 255
                    if pattern == "zero":
                        data = bytes(length)
                    elif pattern == "ones":
                        data = bytes([255]) * length
                    elif pattern == "alternating":
                        data = bytes(85 if i % 2 else 170 for i in range(length))
                    else:
                        data = bytes((i * 37 + seed) & 255 for i in range(length))
                    yield row("grid/%d/%s/%s" % (nbits, kind, pattern), entry,
                              data, dst, orig, relative, nbits)
        for nbits in plan["overlap_counts"]:
            extent = ((nbits + width - 1) // width) * unit
            for dst in plan["overlap_offsets"]:
                for orig in plan["overlap_offsets"]:
                    for relative in plan["overlap_offsets"]:
                        data = bytes((i * 53 + dst * 17 + orig * 29 + relative * 43 + nbits) & 255
                                     for i in range(extent + 8))
                        yield row("overlap/%d/%d/%d/%d" % (nbits, dst, orig, relative),
                                  entry, data, dst, orig, relative, nbits)
        for mask in range(plan["mask_values"]):
            data = bytearray([90] * 24)
            data[0], data[8] = mask ^ 165, mask
            yield row("mask/%d" % mask, entry, data, 16, 0, 8, 8)
        for length in plan["zero_lengths"]:
            for hi, high in enumerate(map(int, plan["high_words"])):
                for alias in (False, True):
                    yield row("zero/%d/%d/%d" % (length, hi, alias), entry,
                              bytes([90]) * length, MASK64, MASK64 if alias else 0, MASK64, high)
        for hi, high in enumerate(map(int, plan["high_words"])):
            yield row("raw-count/%d" % hi, entry, bytes([165]) * 32, 16, 0, 8, high | 17)
            for offset in map(int, plan["wide_offsets"]):
                for slot in range(3):
                    offsets = [16, 0, 8]
                    offsets[slot] = offset
                    yield row("raw-offset/%d/%d/%d" % (hi, offset, slot), entry,
                              bytes([129]) * 32, *offsets, high | 1)
        for nbits in plan["extent_counts"]:
            extent = ((nbits + width - 1) // width) * unit
            for slot in range(3):
                for delta in (-1, 0, 1):
                    offsets = [0, 0, 0]
                    offsets[slot] = extent + 2
                    # Avoid the defined dst==orig shortcut while testing the relative prefix.
                    if slot == 2:
                        offsets[0] = 1
                    length = 2 * extent + 2 + delta
                    yield row("extent/%d/%d/%d" % (nbits, slot, delta), entry,
                              bytes([255]) * length, *offsets, nbits)
        for nbits in (32769, 0xffffffff):
            for alias in (False, True):
                yield row("count-limit/%d/%d" % (nbits, alias), entry, bytes(32),
                          0, 0 if alias else 16, 8, nbits)
        for kind in plan["max_patterns"]:
            yield row("maximum/" + kind, entry, *maximum_case(kind))


def cloned_arguments(case):
    values = case["arguments"]
    return (bytearray(values[0]),) + values[1:]
