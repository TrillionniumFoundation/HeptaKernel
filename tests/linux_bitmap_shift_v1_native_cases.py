#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Canonical native catalog for the unchanged generic bitmap-shift source.

Expected values use the original complete-integer reference and independent
literal fixture. This module imports neither a HIA interpreter nor a loader.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path

import linux_bitmap_shift_v1_cases as original
import linux_bitmap_shift_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
ENTRIES = tuple(reference.ENTRIES)
EINVAL = reference.EINVAL
U64 = reference.MASK64
CATALOG_CASES = 6752
GOLDEN_CASES = 128
ORDINARY_CALLS = (CATALOG_CASES + GOLDEN_CASES) * 8
PREFIX = 32
SUFFIX = 32


def canonical(value):
    """Exact JSON comparison preserves bool/int/float distinctions."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key: " + key)
        result[key] = value
    return result


def parse_record(line):
    return json.loads(line, object_pairs_hook=reject_duplicates,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))


def literal_cases():
    path = ROOT / "tests/fixtures/linux_bitmap_shift_v1/literal-goldens.py.txt"
    tree = ast.parse(path.read_text(encoding="ascii"))
    assignments = [node.value for node in tree.body if isinstance(node, ast.Assign)
                   and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                   and node.targets[0].id == "LITERALS"]
    assert len(assignments) == 1
    rows = ast.literal_eval(assignments[0])
    assert type(rows) is tuple and len(rows) == GOLDEN_CASES
    labels = set()
    for row in rows:
        assert type(row) is tuple and len(row) == 9
        label, entry, source_hex, initial_hex, shift, count, code, after_hex, required = row
        assert all(type(row[i]) is str for i in (0, 1, 2, 3, 7))
        assert all(type(row[i]) is int and 0 <= row[i] <= U64 for i in (4, 5, 6))
        assert required is None or type(required) is int and 0 <= required <= 4096
        assert entry in ENTRIES and (entry, label) not in labels
        labels.add((entry, label))
        source, initial, after = map(bytes.fromhex, (source_hex, initial_hex, after_hex))
        expected = reference.expected(entry, source, initial, shift, count)
        assert expected == {
            "return": code, "output": after, "required_bytes": required}
        yield dict(label=label, entry=entry, arguments=(source, bytearray(initial), shift, count))


def expected_record(index, group, case, alignment):
    source, initial, shift, count = case["arguments"]
    assert type(source) is bytes and type(initial) is bytearray
    assert type(shift) is int and 0 <= shift <= U64
    assert type(count) is int and 0 <= count <= U64
    assert type(alignment) is int and 0 <= alignment <= 7
    result = reference.expected(case["entry"], source, initial, shift, count)
    prefix = PREFIX + alignment
    source_root = b"\xa3" * prefix + source + b"\x7d" * SUFFIX
    before = b"\xc7" * prefix + bytes(initial) + b"\x59" * SUFFIX
    after = b"\xc7" * prefix + result["output"] + b"\x59" * SUFFIX
    return dict(index=index, group=group, case=case["label"], entry=case["entry"],
                raw_shift=shift, raw_nbits=count, alignment=alignment,
                source_length=len(source), destination_length=len(initial),
                required_bytes=result["required_bytes"], return_u64=result["return"],
                source_root_before=source_root.hex(), source_root_after=source_root.hex(),
                destination_root_before=before.hex(), destination_root_after=after.hex())


def expected_records():
    index = 0
    for group, source in (("corpus", original.selected_cases), ("golden", literal_cases)):
        cases = 0
        labels = set()
        for case in source():
            assert (case["entry"], case["label"]) not in labels
            labels.add((case["entry"], case["label"]))
            cases += 1
            for alignment in range(8):
                yield expected_record(index, group, case, alignment)
                index += 1
        assert cases == (CATALOG_CASES if group == "corpus" else GOLDEN_CASES)
    assert index == ORDINARY_CALLS


def protected_noaccess_cases():
    index = 0
    for entry, (_, width) in reference.ENTRIES.items():
        unit = width // 8
        rows = (("destination-cap", 0, 4097, U64, 0, EINVAL),
                ("source-cap", 4097, 0, U64, 0, EINVAL),
                ("u64-caps", U64, U64, 0, 1, EINVAL),
                ("empty", 0, 0, U64, 0, 0),
                ("empty-alias", 17, 19, U64, 0xffffffff00000000, 0),
                ("count-bound", 4096, 4096, 0, 32769, EINVAL),
                ("short-destination", unit, unit - 1, 0, 1, EINVAL),
                ("short-source", unit - 1, unit, 0, 1, EINVAL),
                ("offset-refusal", unit, unit, width * 2, 1, EINVAL))
        for label, source_length, destination_length, shift, count, code in rows:
            for alignment in range(8):
                yield dict(index=index, group="protected-noaccess", case=label,
                           entry=entry, source_length=source_length,
                           destination_length=destination_length, raw_shift=shift,
                           raw_nbits=count, alignment=alignment, return_u64=code)
                index += 1


def protected_guard_records(page_size):
    assert page_size >= 4096 and page_size % 4096 == 0
    index = 0
    for entry, (_, width) in reference.ENTRIES.items():
        length = width // 4 + 3
        for placement in ("front", "end"):
            offset = 0 if placement == "front" else page_size - length
            source_page = original.patterned(page_size, 39)
            destination_page = original.patterned(page_size, 187)
            source = source_page[offset:offset + length]
            initial = destination_page[offset:offset + length]
            for shift in (0, 1, width - 1, width, width + 1, width * 2, width * 3 - 1):
                result = reference.expected(entry, source, initial, shift, width + 1)
                assert result["return"] == 0
                after = (destination_page[:offset] + result["output"] +
                         destination_page[offset + length:])
                yield dict(index=index, group="protected-guard-pages", case=placement,
                           entry=entry, page_bytes=page_size, source_offset=offset,
                           destination_offset=offset, source_length=length,
                           destination_length=length, raw_shift=shift, raw_nbits=width + 1,
                           return_u64=0, source_root_before=source_page.hex(),
                           source_root_after=source_page.hex(),
                           destination_root_before=destination_page.hex(),
                           destination_root_after=after.hex())
                index += 1


def protected_zero_records():
    index = 0
    for entry, (_, width) in reference.ENTRIES.items():
        unit = width // 8
        for alignment in range(8):
            for shift in (width, width + 1):
                prefix = PREFIX + alignment
                before = b"\xc7" * prefix + b"\xa5" * (unit + 3) + b"\x59" * SUFFIX
                after = b"\xc7" * prefix + bytes(unit) + b"\xa5" * 3 + b"\x59" * SUFFIX
                yield dict(index=index, group="protected-zero-source", entry=entry,
                           alignment=alignment, source_length=unit, destination_length=unit + 3,
                           raw_shift=shift, raw_nbits=1, source_access="PROT_NONE",
                           return_u64=0, destination_root_before=before.hex(),
                           destination_root_after=after.hex())
                index += 1


CONTROL_CHANGES = (
    ("lost-left-carry", "bit.or(lc_lower,lc_carry)", "bit.or(lc_lower,lc_lower)", 2),
    ("unmasked-right-tail", "bit.and(rc_wide,rc_mask)", "bit.or(rc_wide,rc_wide)", 2),
    ("rejects-equal-offset", "compare.le(sb_off,sb_words)", "compare.lt(sb_off,sb_words)", 4),
    ("full-width-count", "bit.and(no_count,no_mask)", "bit.or(no_count,no_count)", 4),
    ("full-width-shift", "bit.and(no_shift,no_mask)", "bit.or(no_shift,no_shift)", 4),
)


def control_sources():
    source = (ROOT / "src/linux_bitmap_shift_v1.hepta").read_text()
    for name, before, after, count in CONTROL_CHANGES:
        assert source.count(before) == count
        yield name, source.replace(before, after).encode()


def control_records(name):
    index = 0
    for entry, (operation, width) in reference.ENTRIES.items():
        unit = width // 8
        if name == "lost-left-carry":
            if operation != "left":
                continue
            source, shift, count = b"\x80" + bytes(unit * 2 - 1), 1, width * 2
        elif name == "unmasked-right-tail":
            if operation != "right":
                continue
            source, shift, count = b"\xff" * (unit * 2), 1, width + 1
        elif name == "rejects-equal-offset":
            source, shift, count = b"\x37" * unit, width, 1
        elif name == "full-width-count":
            source, shift, count = b"\x81" * unit, 0, (1 << 32) + 1
        elif name == "full-width-shift":
            source, shift, count = b"\x81" * unit, (1 << 32) + 1, width
        else:
            raise ValueError("unknown compiled control")
        case = dict(label=name + "/" + entry, entry=entry,
                    arguments=(source, bytearray(b"\xa5" * len(source)), shift, count))
        yield expected_record(index, "control/" + name, case, index % 8)
        index += 1
