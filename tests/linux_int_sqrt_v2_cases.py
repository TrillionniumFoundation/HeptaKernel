#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve all existing scalar roots and use separately typed original-C calls."""
from __future__ import annotations

from copy import deepcopy
import linux_int_sqrt_native_cases as original
import linux_int_sqrt_v1_reference as independent

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
EXPORTS = {"sqrt32": "native_linux_int_sqrt32_v1", "sqrt64": "native_linux_int_sqrt64_v1"}
WIDTHS = {EXPORTS["sqrt32"]: 32, EXPORTS["sqrt64"]: 64}
RETURN_TYPES = {EXPORTS["sqrt32"]: "unsigned long", EXPORTS["sqrt64"]: "u32"}


def case(name, entry, value):
    assert type(name) is str and name
    assert type(entry) is str and entry in WIDTHS
    assert type(value) is int and 0 <= value <= MASK
    return dict(id=name, entry=entry, value=value)


def model(row):
    assert set(row) == {"id", "entry", "value"}
    case(row["id"], row["entry"], row["value"])
    entry, value = row["entry"], row["value"]
    result = independent.expected(entry, value)
    assert type(result) is int and 0 <= result < (1 << (WIDTHS[entry] // 2))
    return dict(return_u64=result,
                original_c_args=[value & U32 if WIDTHS[entry] == 32 else value],
                original_c_return=result, original_c_return_type=RETURN_TYPES[entry])


def cases():
    rows = original.selected_cases()
    assert len(rows) == 15362 and len({r["id"] for r in rows}) == 15362
    counts = {entry: 0 for entry in WIDTHS}
    for row in rows:
        assert row["entry"] in WIDTHS and row["output_index"] is None and len(row["args"]) == 1
        counts[row["entry"]] += 1
        yield case(row["id"], row["entry"], row["args"][0])
    assert counts == {entry: 7681 for entry in WIDTHS}


def changes():
    return {
        "sqrt32-not-normalized": (32, (1 << 32) + 4,
            'word_mask:u64 = const() {"value":4294967295}',
            'word_mask:u64 = const() {"value":18446744073709551615}'),
        "sqrt64-truncated": (64, 1 << 32,
            'word_mask:u64 = const() {"value":18446744073709551615}',
            'word_mask:u64 = const() {"value":4294967295}'),
        "sqrt32-initial-power-too-small": (32, U32,
            'initial_power:u64 = const() {"value":1073741824}',
            'initial_power:u64 = const() {"value":268435456}'),
        "sqrt64-initial-power-too-small": (64, MASK,
            'initial_power:u64 = const() {"value":4611686018427387904}',
            'initial_power:u64 = const() {"value":1152921504606846976}'),
        "sqrt32-strict-comparison": (32, 4,
            "take:bool = compare.ge(step_x,trial)", "take:bool = compare.gt(step_x,trial)"),
        "sqrt64-strict-comparison": (64, 1 << 32,
            "take:bool = compare.ge(step_x,trial)", "take:bool = compare.gt(step_x,trial)"),
        "sqrt32-return-plus-one": (32, 0,
            "  ret(done_y)",
            '  increment:u64 = const() {"value":1}\n  wrong_root:u64 = int.add.wrap(done_y,increment)\n  ret(wrong_root)'),
        "sqrt64-return-plus-one": (64, MASK,
            "  ret(done_y)",
            '  increment:u64 = const() {"value":1}\n  wrong_root:u64 = int.add.wrap(done_y,increment)\n  ret(wrong_root)'),
    }


def variants(source):
    for name, (width, value, old, new) in changes().items():
        entry = EXPORTS["sqrt" + str(width)]
        start = source.index("fn " + entry + "(")
        end = source.index("\nend\n", start) + len("\nend\n")
        body = source[start:end]
        assert body.count(old) == 1, name
        candidate = source[:start] + body.replace(old, new) + source[end:]
        witness = case("incorrect/" + name, entry, value)
        yield name, candidate, deepcopy(witness)


def incorrect_outcome(name, witness):
    width, value, _, _ = changes()[name]
    assert witness == case("incorrect/" + name, EXPORTS["sqrt" + str(width)], value)
    x = value & (U32 if width == 32 else MASK)
    if name == "sqrt32-not-normalized":
        x = value
    elif name == "sqrt64-truncated":
        x = value & U32
    power = 1 << (width - 2)
    if name.endswith("initial-power-too-small"):
        power >>= 2
    y = 0
    while power:
        trial = (y + power) & MASK
        y >>= 1
        take = x > trial if name.endswith("strict-comparison") else x >= trial
        if take:
            x = (x - trial) & MASK
            y = (y + power) & MASK
        power >>= 2
    if name.endswith("return-plus-one"):
        y = (y + 1) & MASK
    result = model(witness)
    assert result["return_u64"] != y, name
    # Retain the complete observed HIA result, including wrong 2**32.
    result["return_u64"] = y
    return result
