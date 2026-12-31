#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic timeconv ABI/owner/record contracts, never native observations.

Every pointer, sealed-library binding, allocation description and record below
is handmade. The fixed calendar answers are independent constants; no fixture
calls catalog.model, adapter.outcomes, a catalog generator, Buffers, Allocation,
an original-C/HIA function, a compiler or a decoder. verify_row is the pure
saved-record contract under test and may use its normal model internally.
No synthetic PID or address is evidence of an executed target.
"""
from __future__ import annotations

import copy
import ctypes as C
from pathlib import Path
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_timeconv_v1_native_adapter as adapter

MOD = 1 << 64
MASK = MOD - 1
BAD = MOD - 22
PAGE = 4096
HIA_NAME = "native_linux_time64_to_tm_v1"
C_NAME = "oracle_time64_to_tm"
HIA_SIGNATURE = {
    "entry": HIA_NAME,
    "parameters": ["void-pointer", "unsigned-size_t64", "unsigned-u64", "unsigned-u64"],
    "result": "unsigned-u64",
}
C_SIGNATURE = {
    "entry": C_NAME,
    "parameters": ["signed-long-long64", "signed-int32", "mutable-void-pointer"],
    "result": "void",
}
# Linux LP64 struct tm: the four bytes at 20..23 are padding, not a field.
LAYOUT = (
    ("tm_sec", 0, 4), ("tm_min", 4, 4), ("tm_hour", 8, 4),
    ("tm_mday", 12, 4), ("tm_mon", 16, 4), ("tm_year", 24, 8),
    ("tm_wday", 32, 4), ("tm_yday", 36, 4),
)
LIBRARIES = {
    "correct": {"file_bytes": 513, "file_sha256": "11" * 32,
                "text_bytes": 257, "text_sha256": "21" * 32, "seals": 15},
    "original_c": {"file_bytes": 514, "file_sha256": "12" * 32,
                   "text_bytes": 258, "text_sha256": "22" * 32, "seals": 15},
}
# Tuple order follows LAYOUT; tm_mon is zero-based, tm_year relative to 1900.
EPOCH = (0, 0, 0, 1, 0, 70, 4, 0)
BEFORE_EPOCH = (59, 59, 23, 31, 11, 69, 3, 364)
DECEMBER_30 = (58, 59, 23, 30, 11, 69, 2, 363)
LEAP_2000 = (0, 0, 0, 29, 1, 100, 2, 59)
MARCH_1900 = (0, 0, 0, 1, 2, 0, 4, 59)
YEAR_ZERO = (0, 0, 0, 1, 0, -1900, 6, 0)
YEAR_ONE = (0, 0, 0, 1, 0, -1899, 1, 0)
YEAR_100 = (0, 0, 0, 1, 0, -1800, 5, 0)
YEAR_400 = (0, 0, 0, 1, 0, -1500, 6, 0)
# Jan 1, year 4294969196: tm_year is exactly 2**32. Counting whole Gregorian
# years from 1970 gives 1568704567042 days, or 135536074592428800 seconds.
# The day count modulo seven is four, so its weekday is Monday (one).
WIDE_YEAR = (0, 0, 0, 1, 0, 4294967296, 1, 0)
FIXED_VECTORS = (
    ("epoch", 0, 0, EPOCH),
    ("negative-second", -1, 0, BEFORE_EPOCH),
    ("offset-negative-one", 0, -1, BEFORE_EPOCH),
    ("offset-high32-alias", 0, 0x80000000FFFFFFFF, BEFORE_EPOCH),
    ("leap-2000", 951782400, 0, LEAP_2000),
    ("century-1900", -2203891200, 0, MARCH_1900),
    ("year-zero", -62167219200, 0, YEAR_ZERO),
    ("year-one", -62135596800, 0, YEAR_ONE),
    ("year-100", -59011459200, 0, YEAR_100),
    ("year-400", -49544438400, 0, YEAR_400),
    ("wide-year", 135536074592428800, 0, WIDE_YEAR),
)


def fixture_root(seed):
    return bytes((seed + position * 17) & 255 for position in range(64))


def fixture_case(label="synthetic-epoch", seconds=0, offset=0, *,
                 length=48, view_offset=3, before=None, step=None, updates=None):
    before = fixture_root(0x31) if before is None else bytes(before)
    case = {
        "id": label, "label": label, "operation": "to_tm", "entry": HIA_NAME,
        "roots_hex": [before.hex()],
        "views": [{"root": 0, "offset": view_offset, "length": length}],
        "raw_seconds": seconds % MOD, "raw_offset": offset % MOD,
    }
    if step is not None:
        case.update(retained_group="synthetic-independent-owner-history",
                    retained_step=step, caller_updates=copy.deepcopy(updates or []))
    return case


def fixture_spec(case, *, group="ordinary"):
    return {
        "group": group, "variant": "correct", "case": copy.deepcopy(case),
        "alignment_offsets": [] if group == "raw-pointer" else [case["views"][0]["offset"]],
    }


def fixture_store(before, view_offset, values):
    """Write literal field values only; preserve every padding/guard/tail byte."""
    result = bytearray(before)
    if values is not None:
        if len(values) != len(LAYOUT):
            raise ValueError("Synthetic field inventory is incomplete")
        for (_, displacement, width), value in zip(LAYOUT, values, strict=True):
            if type(value) is not int:
                raise ValueError("Synthetic calendar value is not an exact integer")
            start = view_offset + displacement
            result[start:start + width] = (value % (1 << (8 * width))).to_bytes(width, "little")
    return bytes(result)


def fixture_updates(before, updates):
    result = bytearray(before)
    for item in updates:
        raw = bytes.fromhex(item["bytes_hex"])
        start = item["offset"]
        if (type(item["root"]) is not int or item["root"] != 0 or
                type(start) is not int or not 0 <= start <= len(result) or
                len(raw) > len(result) - start):
            raise ValueError("Synthetic caller update is outside its sole owner")
        result[start:start + len(raw)] = raw
    return bytes(result)


def fixture_memory(logical, index, alignment, *, c_reference=False, protected=False, base=None):
    """Handmade saved Allocation description; no allocation or dereference."""
    logical = bytes(logical)
    base = (0x300000 if c_reference else 0x100000) if base is None else base
    extra = 7 if c_reference else 0
    length = len(logical) + extra
    if protected:
        size = ((length + 64 + PAGE - 1) // PAGE) * PAGE
        offset = size - length
    else:
        offset = 64 + (index * 3) % 16
        size = offset + length + 64
    body_address = base + offset
    pad = (-body_address - alignment) % 8 if c_reference else 0
    complete = b"\x91" * offset + b"\xC7" * pad + logical + b"\xC7" * (extra - pad)
    if not protected:
        complete += b"\xB1" * 64
    return {
        "allocation_index": index, "c_reference": c_reference, "raw": False,
        "alignment_offsets": [alignment],
        "roots": [{
            "role": 0,
            "description": {
                "base": base, "body_address": body_address, "offset": offset,
                "length": length, "bytes": size, "protected": protected,
                "readonly_mapping": False, "exact_root_end_prot_none": protected,
            },
            "logical_offset": pad, "logical_bytes": len(logical),
            "complete_hex": complete.hex(),
        }],
    }


def fixture_logical(memory):
    item = memory["roots"][0]
    start = item["description"]["offset"] + item["logical_offset"]
    return bytes.fromhex(item["complete_hex"])[start:start + item["logical_bytes"]]


def fixture_address(memory):
    item = memory["roots"][0]
    return item["description"]["body_address"] + item["logical_offset"]


def fixture_side(side, before, after, argv, value, called=True):
    return {
        "called": called, "entry": HIA_NAME if side == "hia" else C_NAME,
        "signature": copy.deepcopy(HIA_SIGNATURE if side == "hia" else C_SIGNATURE),
        "argv": copy.deepcopy(argv), "before": before, "after": after, "value": value,
        "library_before": copy.deepcopy(LIBRARIES["correct" if side == "hia" else "original_c"]),
        "library_after": copy.deepcopy(LIBRARIES["correct" if side == "hia" else "original_c"]),
    }


def fixture(case=None, values=EPOCH, *, index=5, allocation_index=None,
            group="ordinary", c_before=None, h_base=None, c_base=None):
    """Build a row from literal values and independent HIA/C initial bytes."""
    case = fixture_case() if case is None else copy.deepcopy(case)
    spec = fixture_spec(case, group=group)
    allocation_index = index if allocation_index is None else allocation_index
    protected = group == "protected"
    h_before = bytes.fromhex(case["roots_hex"][0])
    c_before = fixture_root(0xA7) if c_before is None else bytes(c_before)
    view = case["views"][0]
    admitted = 40 <= view["length"] < 1 << 63
    if admitted != (values is not None):
        raise ValueError("Synthetic refusal and literal answer disagree")
    h_after = fixture_store(h_before, view["offset"], values)
    c_after = fixture_store(c_before, view["offset"], values)
    h0 = fixture_memory(h_before, allocation_index, view["offset"],
                        protected=protected, base=h_base)
    h1 = fixture_memory(h_after, allocation_index, view["offset"],
                        protected=protected, base=h_base)
    c0 = fixture_memory(c_before, allocation_index, view["offset"], c_reference=True,
                        protected=protected, base=c_base)
    c1 = fixture_memory(c_after, allocation_index, view["offset"], c_reference=True,
                        protected=protected, base=c_base)
    seconds = case["raw_seconds"]
    signed_seconds = seconds if seconds < 1 << 63 else seconds - MOD
    low_offset = case["raw_offset"] % (1 << 32)
    signed_offset = low_offset if low_offset < 1 << 31 else low_offset - (1 << 32)
    h_argv = [fixture_address(h0) + view["offset"], view["length"],
              seconds, case["raw_offset"]]
    c_argv = [signed_seconds, signed_offset, fixture_address(c0) + view["offset"]] if admitted else None
    row = {
        "index": index, "spec": copy.deepcopy(spec), "c_before_roots_hex": [c_before.hex()],
        "hia": fixture_side("hia", h0, h1, h_argv, 0 if admitted else BAD),
        "original_c": fixture_side("original_c", c0, c1, c_argv, None, admitted),
    }
    return SimpleNamespace(
        row=row, spec=spec, index=index, allocation_index=allocation_index, protected=protected,
        c_before=[c_before.hex()], h_after=h_after, c_after=c_after, fields=values,
    )


def raw_fixture(length=39, *, index=6, seconds=1 << 63, offset=0xFFFFFFFF80000000):
    case = {
        "id": "synthetic-null", "label": "synthetic-null", "operation": "to_tm",
        "entry": HIA_NAME, "raw_seconds": seconds, "raw_offset": offset,
        "lengths": [length], "null_pointer": True, "no_access": True,
    }
    spec = fixture_spec(case, group="raw-pointer")
    memory = {"allocation_index": index, "c_reference": False, "raw": True,
              "alignment_offsets": [], "roots": []}
    h = fixture_side("hia", copy.deepcopy(memory), copy.deepcopy(memory),
                     [0, length, seconds, offset], BAD)
    return SimpleNamespace(
        row={"index": index, "spec": copy.deepcopy(spec), "c_before_roots_hex": None,
             "hia": h, "original_c": None},
        spec=spec, index=index, allocation_index=index, protected=True, c_before=None,
    )


def replace_logical(memory, logical):
    item = memory["roots"][0]
    raw = bytearray.fromhex(item["complete_hex"])
    start = item["description"]["offset"] + item["logical_offset"]
    if len(logical) != item["logical_bytes"]:
        raise ValueError("Synthetic replacement changed owner size")
    raw[start:start + len(logical)] = logical
    item["complete_hex"] = raw.hex()


def corrupt_byte(memory, position):
    raw = bytearray.fromhex(memory["roots"][0]["complete_hex"])
    raw[position] ^= 1
    memory["roots"][0]["complete_hex"] = raw.hex()


def retained_fixtures():
    """Twelve handmade records; not the native catalog or its execution count."""
    choices = (
        (0, 0, 48, EPOCH), (-1, 0, 48, BEFORE_EPOCH),
        (-62167219200, 0, 48, YEAR_ZERO), (951782400, 0, 48, LEAP_2000),
        (1, 0, 39, None), (-2203891200, 0, 48, MARCH_1900),
        (135536074592428800, 0, 48, WIDE_YEAR),
        (86400, -1, 48, (59, 59, 23, 1, 0, 70, 4, 0)),
        (0, (1 << 32) | 1, 48, (1, 0, 0, 1, 0, 70, 4, 0)),
        (-1, 0, 0, None), (-86401, -1, 48, DECEMBER_30),
        (-49544438400, 0, 48, YEAR_400),
    )
    h_previous, c_previous = fixture_root(0x31), fixture_root(0xA7)
    result = []
    for step, (seconds, offset, length, values) in enumerate(choices):
        updates = []
        if step in (2, 6, 10):
            updates = [{"root": 0, "offset": 23, "bytes_hex": bytes((0xC0 + step, 3, 0xA7, step)).hex()},
                       {"root": 0, "offset": 63, "bytes_hex": bytes((step,)).hex()}]
        h_before = fixture_updates(h_previous, updates)
        c_before = fixture_updates(c_previous, updates)
        case = fixture_case("synthetic-retained-%02d" % step, seconds, offset,
                            length=length, before=h_before, step=step, updates=updates)
        current = fixture(case, values, index=100 + step, allocation_index=17,
                          group="persistent", c_before=c_before)
        result.append(current)
        h_previous, c_previous = current.h_after, current.c_after
    return result


class TimeconvNativeContractTests(unittest.TestCase):
    def setUp(self):
        forbidden = AssertionError("Synthetic contract attempted target/process/allocation")
        for owner, name in (
            (adapter, "Buffers"), (adapter.transport, "Allocation"),
            (C, "CDLL"), (C, "PyDLL"), (C, "CFUNCTYPE"),
            (C, "memmove"), (C, "memset"), (C, "create_string_buffer"),
            (C, "string_at"), (subprocess, "Popen"),
        ):
            patcher = mock.patch.object(owner, name, side_effect=forbidden)
            patcher.start()
            self.addCleanup(patcher.stop)

    def check(self, saved, row=None):
        return adapter.verify_row(
            saved.row if row is None else row, saved.spec, saved.index,
            copy.deepcopy(LIBRARIES), saved.c_before,
            protected=saved.protected, allocation_index=saved.allocation_index,
        )

    def rejects(self, saved, mutation):
        row = copy.deepcopy(saved.row)
        mutation(row)
        with self.assertRaises(ValueError):
            self.check(saved, row)

    def test_fixture_construction_never_asks_model_or_catalog_for_answers(self):
        patches = [
            mock.patch.object(adapter, "outcomes", side_effect=AssertionError("fixture oracle")),
            mock.patch.object(adapter.catalog, "model", side_effect=AssertionError("fixture model")),
            mock.patch.object(adapter.catalog, "cases", side_effect=AssertionError("catalog")),
            mock.patch.object(adapter.catalog, "persistent_cases", side_effect=AssertionError("catalog")),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        rows = retained_fixtures()
        self.assertEqual(len(rows), 12)
        self.assertEqual(fixture().row["hia"]["value"], 0)
        self.assertEqual(raw_fixture().row["hia"]["value"], BAD)
        self.assertNotEqual(rows[0].c_before, rows[0].spec["case"]["roots_hex"])

    def test_independent_language_and_physical_signatures(self):
        self.assertEqual(adapter.signature("hia"), HIA_SIGNATURE)
        self.assertEqual(adapter.signature("original_c"), C_SIGNATURE)
        self.assertEqual(adapter.ctypes_signature("hia"),
                         ([C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint64], C.c_uint64))
        self.assertEqual(adapter.ctypes_signature("original_c"),
                         ([C.c_longlong, C.c_int, C.c_void_p], None))
        self.assertEqual(adapter.hia_exports(), {HIA_NAME: {"parameters": [7, 1, 1]}})
        self.assertEqual(adapter.c_exports(), {C_NAME: ([C.c_longlong, C.c_int, C.c_void_p], None)})
        self.assertEqual(C.sizeof(C.c_longlong), 8)
        self.assertEqual(C.sizeof(C.c_int), 4)
        self.assertEqual(C.sizeof(C.c_void_p), 8)
        for side, operation in (("c", "to_tm"), ("hia", "read"), ("original_c", "init")):
            with self.assertRaises(ValueError):
                adapter.signature(side, operation)

    def test_actual_ctypes_declaration_not_just_symbol_name(self):
        expected = {
            "hia": ([C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint64], C.c_uint64),
            "original_c": ([C.c_longlong, C.c_int, C.c_void_p], None),
        }
        for side, (args, result) in expected.items():
            with self.subTest(side=side):
                adapter.verify_function(SimpleNamespace(argtypes=list(args), restype=result), side)
                bad = [
                    (tuple(args), result), (args[:-1], result), (args + [C.c_void_p], result),
                    (list(args), C.c_void_p), (list(args), C.c_int),
                ]
                if side == "original_c":
                    bad.extend([
                        ([C.c_uint64, C.c_int, C.c_void_p], None),
                        ([C.c_longlong, C.c_uint32, C.c_void_p], None),
                        ([C.c_longlong, C.c_longlong, C.c_void_p], None),
                    ])
                for parameters, wrong_result in bad:
                    with self.assertRaises(ValueError):
                        adapter.verify_function(SimpleNamespace(argtypes=parameters, restype=wrong_result), side)

    def test_full_u64_return_and_genuine_c_void_are_not_coerced(self):
        for value in (0, 1, 1 << 32, 1 << 63, BAD, MASK):
            self.assertIs(adapter.typed_return("hia", "to_tm", value), value)
        for value in (False, True, 0.0, 1.0, -1, MOD, None, "0"):
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                adapter.typed_return("hia", "to_tm", value)
        self.assertIsNone(adapter.typed_return("original_c", "to_tm", None))
        for value in (0, False, 0.0, MASK, "None", []):
            with self.subTest(c_value=repr(value)), self.assertRaises(ValueError):
                adapter.typed_return("original_c", "to_tm", value)

    def test_signed_c_values_and_raw_hia_words_are_both_complete(self):
        for raw_seconds, expected_seconds in (
            (0, 0), (MASK, -1), (1 << 63, -(1 << 63)), ((1 << 63) - 1, (1 << 63) - 1),
        ):
            for raw_offset, expected_offset in (
                (0, 0), (0xFFFFFFFF00000001, 1), (0x80000000, -(1 << 31)),
                (0x12345678FFFFFFFF, -1), (0xFFFFFFFF7FFFFFFF, (1 << 31) - 1),
            ):
                case = fixture_case(seconds=raw_seconds, offset=raw_offset)
                self.assertEqual(adapter.argument_words("hia", case, {0: 0x1000}),
                                 [0x1003, 48, raw_seconds, raw_offset])
                self.assertEqual(adapter.argument_words("original_c", case, {0: 0x1000}),
                                 [expected_seconds, expected_offset, 0x1003])

    def test_argument_transport_rejects_nonwords_wrong_roots_and_overflow(self):
        case = fixture_case()
        for addresses in ({}, {0: 0}, {False: 0x1000}, {0: 0x1000, 1: 0x2000},
                          {0: float(0x1000)}, {0: MASK - 1}, {0: -1}):
            with self.subTest(addresses=addresses), self.assertRaises(ValueError):
                adapter.argument_words("hia", case, addresses)
        for field in ("raw_seconds", "raw_offset"):
            for value in (True, False, 1.0, -1, MOD):
                altered = copy.deepcopy(case)
                altered[field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    adapter.argument_words("hia", altered, {0: 0x1000})
        changed = copy.deepcopy(case)
        changed["views"][0]["root"] = False
        with self.assertRaises(ValueError):
            adapter.argument_words("hia", changed, {0: 0x1000})
        self.assertIsNone(adapter.argument_words("original_c", case, {}, called=False))
        raw = raw_fixture()
        self.assertEqual(adapter.argument_words("hia", raw.spec["case"], {}, raw=True),
                         raw.row["hia"]["argv"])
        with self.assertRaises(ValueError):
            adapter.argument_words("original_c", raw.spec["case"], {}, raw=True)

    def test_literal_calendar_vectors_and_independent_complete_owners(self):
        for name, seconds, offset, fields in FIXED_VECTORS:
            with self.subTest(name=name):
                saved = fixture(fixture_case(name, seconds, offset), fields)
                result = self.check(saved)
                self.assertEqual(result["wanted"]["return_u64"], 0)
                self.assertEqual(result["wanted"]["roots_after_hex"], [saved.h_after.hex()])
                self.assertEqual(result["c_expected"]["original_c_roots_after_hex"], [saved.c_after.hex()])
                self.assertNotEqual(saved.h_after, saved.c_after)
                for side in ("hia", "original_c"):
                    before = fixture_logical(saved.row[side]["before"])
                    after = fixture_logical(saved.row[side]["after"])
                    self.assertEqual(after[23:27], before[23:27])
                    self.assertEqual(after[:3], before[:3])
                    self.assertEqual(after[43:], before[43:])

    def test_tm_year_keeps_all_eight_bytes_and_padding_is_not_a_field(self):
        saved = fixture(fixture_case("wide", 135536074592428800), WIDE_YEAR)
        self.check(saved)
        start = 3 + 24
        self.assertEqual(saved.h_after[start:start + 8], b"\0\0\0\0\x01\0\0\0")
        self.assertEqual(tuple(adapter.fields_from_memory(saved.row["hia"]["after"], saved.spec["case"])),
                         tuple(name for name, _, _ in LAYOUT))
        for side in ("hia", "original_c"):
            def zero_high(row, side=side):
                raw = bytearray(fixture_logical(row[side]["after"]))
                raw[start + 4:start + 8] = b"\0" * 4
                replace_logical(row[side]["after"], raw)
            self.rejects(saved, zero_high)
        def zero_both(row):
            for side in ("hia", "original_c"):
                raw = bytearray(fixture_logical(row[side]["after"]))
                raw[start + 4:start + 8] = b"\0" * 4
                replace_logical(row[side]["after"], raw)
        self.rejects(saved, zero_both)

    def test_saved_hia_status_is_full_width_and_strictly_typed(self):
        good = fixture()
        refused = fixture(fixture_case(length=39), None)
        for saved in (good, refused):
            self.check(saved)
            expected = saved.row["hia"]["value"]
            for value in (False, True, float(expected), -1, MOD, expected ^ (1 << 32)):
                with self.subTest(expected=expected, value=repr(value)):
                    self.rejects(saved, lambda row, value=value: row["hia"].__setitem__("value", value))
        self.rejects(refused, lambda row: row["hia"].__setitem__("value", BAD & 0xFFFFFFFF))

    def test_saved_c_void_never_becomes_numeric_zero_or_hia_status(self):
        for saved in (fixture(), fixture(fixture_case(length=39), None)):
            self.check(saved)
            for value in (0, False, 0.0, BAD, MASK, "None"):
                with self.subTest(value=repr(value)):
                    self.rejects(saved, lambda row, value=value: row["original_c"].__setitem__("value", value))

    def test_entry_signature_and_both_sealed_library_bindings_are_required(self):
        saved = fixture()
        for side in ("hia", "original_c"):
            self.rejects(saved, lambda row, side=side: row[side].__setitem__("entry", "other"))
            self.rejects(saved, lambda row, side=side: row[side]["signature"].__setitem__("result", "unsigned-int32"))
            self.rejects(saved, lambda row, side=side: row[side]["signature"]["parameters"].append("unsigned-u64"))
            for phase in ("library_before", "library_after"):
                self.rejects(saved, lambda row, side=side, phase=phase:
                             row[side][phase].__setitem__("file_sha256", "00" * 32))
                self.rejects(saved, lambda row, side=side, phase=phase:
                             row[side][phase].__setitem__("seals", 15.0))

    def test_every_short_captured_extent_refuses_without_changing_any_owner(self):
        for length in (0, 1, 7, 20, 31, 39):
            saved = fixture(fixture_case(length=length), None)
            self.check(saved)
            self.assertEqual(saved.row["hia"]["before"], saved.row["hia"]["after"])
            self.assertEqual(saved.row["original_c"]["before"], saved.row["original_c"]["after"])
            self.assertIs(saved.row["original_c"]["called"], False)
            self.assertIsNone(saved.row["original_c"]["argv"])
            self.assertIsNone(saved.row["original_c"]["value"])
            for side in ("hia", "original_c"):
                self.rejects(saved, lambda row, side=side:
                             corrupt_byte(row[side]["after"], row[side]["after"]["roots"][0]["description"]["offset"]))

    def test_skipped_c_requires_complete_record_and_null_arguments(self):
        saved = fixture(fixture_case(length=39), None)
        self.check(saved)
        for value in (True, 0, 1, None):
            self.rejects(saved, lambda row, value=value: row["original_c"].__setitem__("called", value))
        for args in ([], [0, 0, 0], [0, 0, 1 << 40]):
            self.rejects(saved, lambda row, args=args: row["original_c"].__setitem__("argv", args))
        self.rejects(saved, lambda row: row.__setitem__("original_c", None))
        called = fixture()
        self.rejects(called, lambda row: row["original_c"].__setitem__("called", False))
        self.rejects(called, lambda row: row["original_c"].__setitem__("argv", None))

    def test_actual_alignment_uses_real_pointer_with_all_hia_phases(self):
        phases = set()
        for index in range(8):
            saved = fixture(index=index)
            self.check(saved)
            phases.add(saved.row["hia"]["argv"][0] % 8)
            self.assertEqual(saved.row["original_c"]["argv"][2] % 8, 0)
            self.assertNotEqual(saved.row["hia"]["argv"][0], saved.row["original_c"]["argv"][2])
        self.assertEqual(phases, set(range(8)))
        for view_offset in range(8):
            saved = fixture(fixture_case(view_offset=view_offset), index=2, group="protected")
            self.check(saved)
            self.assertEqual(saved.row["original_c"]["argv"][2] % 8, 0)
            self.rejects(saved, lambda row: row["original_c"]["argv"].__setitem__(2, row["original_c"]["argv"][2] + 1))

    def test_memory_numeric_types_and_boolean_flags_are_exact(self):
        saved = fixture()
        for side in ("hia", "original_c"):
            for phase in ("before", "after"):
                for key in ("allocation_index",):
                    self.rejects(saved, lambda row, side=side, phase=phase, key=key:
                                 row[side][phase].__setitem__(key, float(row[side][phase][key])))
                for key in ("role", "logical_offset", "logical_bytes"):
                    self.rejects(saved, lambda row, side=side, phase=phase, key=key:
                                 row[side][phase]["roots"][0].__setitem__(key, float(row[side][phase]["roots"][0][key])))
                for key in ("base", "body_address", "offset", "length", "bytes"):
                    self.rejects(saved, lambda row, side=side, phase=phase, key=key:
                                 row[side][phase]["roots"][0]["description"].__setitem__(
                                     key, float(row[side][phase]["roots"][0]["description"][key])))
                for key in ("c_reference", "raw"):
                    self.rejects(saved, lambda row, side=side, phase=phase, key=key:
                                 row[side][phase].__setitem__(key, int(row[side][phase][key])))
                for key in ("protected", "readonly_mapping", "exact_root_end_prot_none"):
                    self.rejects(saved, lambda row, side=side, phase=phase, key=key:
                                 row[side][phase]["roots"][0]["description"].__setitem__(key, 0))
        self.rejects(saved, lambda row: row["hia"]["before"]["roots"][0].__setitem__("role", False))

    def test_complete_prefix_suffix_and_c_alignment_padding_are_verified(self):
        for group in ("ordinary", "protected"):
            saved = fixture(group=group)
            self.check(saved)
            for side in ("hia", "original_c"):
                for phase in ("before", "after"):
                    memory = saved.row[side][phase]
                    item = memory["roots"][0]
                    desc = item["description"]
                    points = [0, desc["offset"] - 1, desc["bytes"] - 1]
                    if side == "original_c":
                        # Seven bytes belong to C alignment packaging, not the struct.
                        pad = item["logical_offset"]
                        points.append(desc["offset"] if pad else desc["offset"] + item["logical_bytes"])
                    for point in points:
                        with self.subTest(group=group, side=side, phase=phase, point=point):
                            self.rejects(saved, lambda row, side=side, phase=phase, point=point:
                                         corrupt_byte(row[side][phase], point))

    def test_full_logical_owner_tail_and_struct_padding_are_preserved(self):
        saved = fixture()
        for side in ("hia", "original_c"):
            for logical_at in (0, 2, 23, 24, 25, 26, 43, 63):
                def mutation(row, side=side, logical_at=logical_at):
                    memory = row[side]["after"]
                    item = memory["roots"][0]
                    at = item["description"]["offset"] + item["logical_offset"] + logical_at
                    corrupt_byte(memory, at)
                self.rejects(saved, mutation)
        # Mutating both saved endpoints identically is still not a valid guard.
        def both_prefixes(row):
            for phase in ("before", "after"):
                corrupt_byte(row["hia"][phase], 0)
        self.rejects(saved, both_prefixes)

    def test_mapping_flags_and_physical_bounds_are_not_decorative(self):
        for group in ("ordinary", "protected"):
            saved = fixture(group=group)
            for side in ("hia", "original_c"):
                for key in ("protected", "exact_root_end_prot_none", "readonly_mapping"):
                    self.rejects(saved, lambda row, side=side, key=key:
                                 row[side]["before"]["roots"][0]["description"].__setitem__(
                                     key, not row[side]["before"]["roots"][0]["description"][key]))
                for key, value in (("base", 0), ("base", MASK), ("body_address", 0),
                                   ("offset", -1), ("length", 0), ("bytes", 0)):
                    self.rejects(saved, lambda row, side=side, key=key, value=value:
                                 row[side]["before"]["roots"][0]["description"].__setitem__(key, value))
        near_zero = fixture(group="protected", h_base=PAGE)
        with self.assertRaises(ValueError):
            self.check(near_zero)
        not_page_aligned = fixture(group="protected", c_base=0x300001)
        with self.assertRaises(ValueError):
            self.check(not_page_aligned)

    def test_full_hia_c_spans_include_inaccessible_guard_pages(self):
        ordinary = fixture(h_base=0x100000, c_base=0x100000 + 128)
        with self.assertRaises(ValueError):
            self.check(ordinary)
        protected = fixture(group="protected", h_base=0x100000, c_base=0x102000)
        h_pointer = protected.row["hia"]["argv"][0]
        c_pointer = protected.row["original_c"]["argv"][2]
        self.assertLess(h_pointer + 40, c_pointer)
        # The struct byte ranges are separate; the full guard page spans overlap.
        with self.assertRaises(ValueError):
            self.check(protected)
        self.check(fixture(group="protected", h_base=0x100000, c_base=0x103000))

    def test_after_snapshot_cannot_relocate_or_change_generation(self):
        saved = fixture()
        for side in ("hia", "original_c"):
            self.rejects(saved, lambda row, side=side:
                         row[side]["after"].__setitem__("allocation_index", saved.allocation_index + 1))
            self.rejects(saved, lambda row, side=side:
                         row[side]["after"]["roots"][0].__setitem__("logical_offset", 1))
            def move(row, side=side):
                desc = row[side]["after"]["roots"][0]["description"]
                desc["base"] += PAGE
                desc["body_address"] += PAGE
            self.rejects(saved, move)

    def test_saved_schema_cannot_hide_missing_or_extra_side_fields(self):
        saved = fixture()
        for key in ("index", "spec", "c_before_roots_hex", "hia", "original_c"):
            self.rejects(saved, lambda row, key=key: row.pop(key))
        self.rejects(saved, lambda row: row.__setitem__("extra", 0))
        for side in ("hia", "original_c"):
            for key in saved.row[side]:
                self.rejects(saved, lambda row, side=side, key=key: row[side].pop(key))
            self.rejects(saved, lambda row, side=side: row[side].__setitem__("trace", []))
        for index in (False, float(saved.index), -1, saved.index + 1):
            self.rejects(saved, lambda row, index=index: row.__setitem__("index", index))
        self.rejects(saved, lambda row: row["spec"]["case"].__setitem__("id", "other"))
        self.rejects(saved, lambda row: row.__setitem__("c_before_roots_hex", saved.spec["case"]["roots_hex"]))

    def test_raw_null_has_no_c_record_or_allocated_owner(self):
        for length in (0, 1, 7, 39, 1 << 63, MASK - 1, MASK):
            saved = raw_fixture(length)
            self.check(saved)
            self.assertIsNone(saved.row["original_c"])
            self.assertIsNone(saved.row["c_before_roots_hex"])
            self.assertEqual(saved.row["hia"]["before"]["roots"], [])
            self.assertEqual(saved.row["hia"]["before"], saved.row["hia"]["after"])
            self.assertEqual(saved.row["hia"]["argv"],
                             [0, length, 1 << 63, 0xFFFFFFFF80000000])

    def test_raw_null_damage_is_rejected_before_fabricated_memory_can_pass(self):
        saved = raw_fixture()
        fake_c = fixture().row["original_c"]
        self.rejects(saved, lambda row: row.__setitem__("original_c", fake_c))
        self.rejects(saved, lambda row: row.__setitem__("c_before_roots_hex", []))
        for phase in ("before", "after"):
            self.rejects(saved, lambda row, phase=phase:
                         row["hia"][phase].__setitem__("roots", fixture().row["hia"]["before"]["roots"]))
            self.rejects(saved, lambda row, phase=phase:
                         row["hia"][phase].__setitem__("alignment_offsets", [0]))
            self.rejects(saved, lambda row, phase=phase: row["hia"][phase].__setitem__("raw", False))
        for at, value in ((0, 1), (0, False), (1, 39.0), (2, 0), (3, 0)):
            self.rejects(saved, lambda row, at=at, value=value: row["hia"]["argv"].__setitem__(at, value))

    def test_raw_null_can_only_describe_an_early_extent_refusal(self):
        for length in (40, 48, (1 << 63) - 1, True, 39.0):
            with self.subTest(length=length), self.assertRaises(ValueError):
                self.check(raw_fixture(length))
        for key in ("null_pointer", "no_access"):
            saved = raw_fixture()
            self.rejects(saved, lambda row, key=key: row["spec"]["case"].__setitem__(key, False))
        invalid = raw_fixture()
        invalid.spec["case"]["no_access"] = False
        invalid.row["spec"] = copy.deepcopy(invalid.spec)
        with self.assertRaises(ValueError):
            self.check(invalid)

    def test_saved_c_arguments_are_language_values_not_upper_register_bits(self):
        saved = fixture(fixture_case("negative", 0, 0x12345678FFFFFFFF), BEFORE_EPOCH)
        self.check(saved)
        self.assertEqual(saved.row["original_c"]["argv"][:2], [0, -1])
        self.assertEqual(saved.row["hia"]["argv"][3], 0x12345678FFFFFFFF)
        for replacement in (0xFFFFFFFF, 0x12345678FFFFFFFF, MASK, -1.0):
            self.rejects(saved, lambda row, replacement=replacement:
                         row["original_c"]["argv"].__setitem__(1, replacement))
        negative = fixture(fixture_case(seconds=-1), BEFORE_EPOCH)
        self.check(negative)
        self.assertEqual(negative.row["original_c"]["argv"][0], -1)
        for replacement in (MASK, 0xFFFFFFFF, -1.0):
            self.rejects(negative, lambda row, replacement=replacement:
                         row["original_c"]["argv"].__setitem__(0, replacement))
        for args in ([0, -1], [0, -1, saved.row["original_c"]["argv"][2], MASK]):
            self.rejects(saved, lambda row, args=args: row["original_c"].__setitem__("argv", args))

    def test_twelve_retained_steps_use_each_sides_actual_owner_history(self):
        rows = retained_fixtures()
        self.assertEqual(len(rows), 12)
        for at, current in enumerate(rows):
            self.check(current)
            self.assertEqual(current.row["index"], 100 + at)
            for side in ("hia", "original_c"):
                self.assertEqual(current.row[side]["before"]["allocation_index"], 17)
            if at:
                adapter.verify_retained_transition(rows[at - 1].row, current.row)
        self.assertNotEqual(rows[0].h_after[23:27], rows[0].c_after[23:27])
        self.assertEqual(rows[1].c_before[0], rows[0].c_after.hex())
        self.assertEqual(rows[1].spec["case"]["roots_hex"][0], rows[0].h_after.hex())
        # One persistent allocation generation is independent of the observation index.
        with self.assertRaises(ValueError):
            adapter.verify_row(rows[-1].row, rows[-1].spec, rows[-1].index, LIBRARIES,
                               rows[-1].c_before, allocation_index=rows[-1].index)

    def test_retained_c_reset_to_hia_bytes_fails_even_when_standalone_row_is_valid(self):
        old, current = retained_fixtures()[:2]
        forged = fixture(current.spec["case"], current.fields, index=current.index,
                         allocation_index=17, group="persistent",
                         c_before=bytes.fromhex(current.spec["case"]["roots_hex"][0]))
        # The operation alone can be internally consistent on a different owner.
        self.check(forged)
        self.assertNotEqual(forged.c_before, current.c_before)
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(old.row, forged.row)

    def test_retained_c_padding_belongs_to_c_and_survives_its_own_history(self):
        old, current = retained_fixtures()[:2]
        own_c = bytes.fromhex(current.c_before[0])
        h_previous = old.h_after
        self.assertNotEqual(own_c[23:27], h_previous[23:27])
        changed = bytearray(own_c)
        changed[23:27] = h_previous[23:27]
        forged = fixture(current.spec["case"], current.fields, index=current.index,
                         allocation_index=17, group="persistent", c_before=changed)
        self.check(forged)
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(old.row, forged.row)
        # Saving a zeroed C padding observation is rejected too, without touching fields.
        saved = fixture()
        def zero_c_padding(row):
            raw = bytearray(fixture_logical(row["original_c"]["after"]))
            raw[23:27] = b"\0" * 4
            replace_logical(row["original_c"]["after"], raw)
        self.rejects(saved, zero_c_padding)

    def test_retained_sequence_group_variant_and_phase_are_fixed(self):
        rows = retained_fixtures()
        old, current = rows[:2]
        for mutate in (
            lambda row: row.__setitem__("index", old.index),
            lambda row: row["spec"]["case"].__setitem__("retained_step", 3),
            lambda row: row["spec"]["case"].__setitem__("retained_step", True),
            lambda row: row["spec"]["case"].__setitem__("retained_group", "another-session"),
            lambda row: row["spec"].__setitem__("group", "ordinary"),
            lambda row: row["spec"].__setitem__("variant", "other"),
            lambda row: row["spec"].__setitem__("alignment_offsets", [4]),
            lambda row: row["spec"]["case"]["views"][0].__setitem__("offset", 11),
        ):
            changed = copy.deepcopy(current.row)
            mutate(changed)
            with self.assertRaises(ValueError):
                adapter.verify_retained_transition(old.row, changed)
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(old.row, rows[2].row)
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(current.row, old.row)

    def test_retained_real_addresses_and_complete_allocation_identity_cannot_move(self):
        old, current = retained_fixtures()[:2]
        for side in ("hia", "original_c"):
            for field in ("allocation_index", "alignment_offsets"):
                changed = copy.deepcopy(current.row)
                changed[side]["before"][field] = 18 if field == "allocation_index" else [11]
                with self.assertRaises(ValueError):
                    adapter.verify_retained_transition(old.row, changed)
            for key in ("base", "body_address", "offset", "length", "bytes"):
                changed = copy.deepcopy(current.row)
                changed[side]["before"]["roots"][0]["description"][key] += 8
                with self.assertRaises(ValueError):
                    adapter.verify_retained_transition(old.row, changed)
            changed = copy.deepcopy(current.row)
            parameter = 0 if side == "hia" else 2
            changed[side]["argv"][parameter] += 8
            with self.assertRaises(ValueError):
                adapter.verify_retained_transition(old.row, changed)
        changed = copy.deepcopy(current.row)
        changed["original_c"]["library_before"]["file_sha256"] = "33" * 32
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(old.row, changed)

    def test_retained_caller_updates_cover_padding_and_tail_on_both_sides(self):
        rows = retained_fixtures()
        for step in (2, 6, 10):
            old, current = rows[step - 1], rows[step]
            updates = current.spec["case"]["caller_updates"]
            self.assertEqual([update["offset"] for update in updates], [23, 63])
            for side, previous_bytes in (("hia", old.h_after), ("original_c", old.c_after)):
                expected = fixture_updates(previous_bytes, updates)
                self.assertEqual(fixture_logical(current.row[side]["before"]), expected)
                changed = copy.deepcopy(current.row)
                # Omit the tail assignment, retaining the genuine old byte there.
                bad = bytearray(fixture_logical(changed[side]["before"]))
                bad[63] = previous_bytes[63]
                replace_logical(changed[side]["before"], bad)
                if side == "original_c":
                    changed["c_before_roots_hex"] = [bytes(bad).hex()]
                with self.assertRaises(ValueError):
                    adapter.verify_retained_transition(old.row, changed)
                changed = copy.deepcopy(current.row)
                bad = bytearray(fixture_logical(changed[side]["before"]))
                bad[62] ^= 1  # An unannounced assignment is not permitted either.
                replace_logical(changed[side]["before"], bad)
                if side == "original_c":
                    changed["c_before_roots_hex"] = [bytes(bad).hex()]
                with self.assertRaises(ValueError):
                    adapter.verify_retained_transition(old.row, changed)

    def test_retained_refusal_preserves_both_owners_and_next_step_uses_them(self):
        rows = retained_fixtures()
        for step in (4, 9):
            current = rows[step]
            self.check(current)
            for side in ("hia", "original_c"):
                self.assertEqual(current.row[side]["before"], current.row[side]["after"])
            self.assertIsNone(current.row["original_c"]["argv"])
            adapter.verify_retained_transition(rows[step - 1].row, current.row)
            adapter.verify_retained_transition(current.row, rows[step + 1].row)
            changed = copy.deepcopy(current.row)
            raw = bytearray(fixture_logical(changed["original_c"]["after"]))
            raw[0] ^= 1
            replace_logical(changed["original_c"]["after"], raw)
            with self.assertRaises(ValueError):
                self.check(current, changed)

    def test_plan_and_alignment_contract_use_only_mocked_catalog_rows(self):
        first = fixture_case("plan-one", view_offset=3)
        same_phase = fixture_case("plan-two", view_offset=11, step=1, updates=[])
        ordinary = fixture_case("plan-ordinary", view_offset=5)
        raw = raw_fixture().spec["case"]
        wrong = fixture_case("plan-wrong", view_offset=7)
        protected = fixture_case("plan-protected", view_offset=1)
        with mock.patch.object(adapter.catalog, "cases", return_value=iter([ordinary])), \
             mock.patch.object(adapter.catalog, "persistent_cases", return_value=iter([first, same_phase])), \
             mock.patch.object(adapter.catalog, "variants", return_value=iter([("synthetic-wrong", "unused", wrong)])), \
             mock.patch.object(adapter.catalog, "protected_cases", return_value=iter([protected])), \
             mock.patch.object(adapter.catalog, "raw_pointer_cases", return_value=iter([raw])):
            planned = list(adapter.plan("synthetic source sentinel"))
            self.assertEqual([item["group"] for item in planned],
                             ["ordinary", "persistent", "persistent", "incorrect"])
            self.assertEqual([item["alignment_offsets"] for item in planned], [[5], [3], [3], [7]])
            limited = list(adapter.plan("synthetic source sentinel", protected=True))
            self.assertEqual([item["group"] for item in limited], ["protected", "raw-pointer"])
            self.assertEqual(limited[-1]["alignment_offsets"], [])
        bad_phase = fixture_case(view_offset=4)
        with mock.patch.object(adapter.catalog, "cases", return_value=iter([])), \
             mock.patch.object(adapter.catalog, "persistent_cases", return_value=iter([first, bad_phase])):
            with self.assertRaises(ValueError):
                list(adapter.plan("synthetic source sentinel"))
        with self.assertRaises(ValueError):
            list(adapter.plan("synthetic source sentinel", protected=1))

    def test_verify_memory_reconstructs_bytes_not_only_equal_endpoints(self):
        saved = fixture()
        memory = copy.deepcopy(saved.row["hia"]["before"])
        roots = saved.spec["case"]["roots_hex"]
        addresses, spans = adapter.verify_memory(
            memory, saved.spec["case"], roots, saved.allocation_index,
            protected=False, c_reference=False, raw=False, alignment_offsets=[3],
        )
        self.assertEqual(addresses, {0: fixture_address(memory)})
        desc = memory["roots"][0]["description"]
        self.assertEqual(spans, [(desc["base"], desc["base"] + desc["bytes"])])
        memory["roots"][0]["complete_hex"] = memory["roots"][0]["complete_hex"].upper()
        with self.assertRaises(ValueError):
            adapter.verify_memory(memory, saved.spec["case"], roots, saved.allocation_index,
                                  protected=False, c_reference=False, raw=False, alignment_offsets=[3])
        for key, value in (("roots", []), ("extra", None)):
            changed = copy.deepcopy(saved.row["hia"]["before"])
            changed[key] = value
            with self.assertRaises(ValueError):
                adapter.verify_memory(changed, saved.spec["case"], roots, saved.allocation_index,
                                      protected=False, c_reference=False, raw=False, alignment_offsets=[3])
        corrupted = copy.deepcopy(saved.row["hia"]["before"])
        corrupted["roots"][0]["complete_hex"] = corrupted["roots"][0]["complete_hex"][:-2]
        with self.assertRaises(ValueError):
            adapter.verify_memory(corrupted, saved.spec["case"], roots, saved.allocation_index,
                                  protected=False, c_reference=False, raw=False, alignment_offsets=[3])

    def test_complete_original_c_record_cannot_alias_hia_record(self):
        saved = fixture()
        self.rejects(saved, lambda row: row.__setitem__("original_c", copy.deepcopy(row["hia"])))
        self.rejects(saved, lambda row: row["original_c"].__setitem__("before", copy.deepcopy(row["hia"]["before"])))
        self.rejects(saved, lambda row: row["original_c"].__setitem__("after", copy.deepcopy(row["hia"]["after"])))
        self.rejects(saved, lambda row: row["original_c"].__setitem__("argv", copy.deepcopy(row["hia"]["argv"])))
        self.rejects(saved, lambda row: row["hia"].__setitem__("called", False))

    def test_full_argument_list_and_trusted_stimulus_are_bound(self):
        saved = fixture(fixture_case("full-raw", 0, (1 << 32) | 1),
                        (1, 0, 0, 1, 0, 70, 4, 0))
        self.check(saved)
        for at, value in ((0, saved.row["hia"]["argv"][0] + 1), (1, 40),
                          (2, 1 << 32), (3, 1), (1, 48.0)):
            self.rejects(saved, lambda row, at=at, value=value: row["hia"]["argv"].__setitem__(at, value))
        self.rejects(saved, lambda row: row["hia"]["argv"].pop())
        self.rejects(saved, lambda row: row["hia"]["argv"].append(0))
        self.rejects(saved, lambda row: row["spec"]["case"].__setitem__("raw_offset", 1))
        self.rejects(saved, lambda row: row["spec"]["case"]["views"][0].__setitem__("length", 40))

    def test_retained_transition_does_not_accept_missing_or_replaced_side(self):
        old, current = retained_fixtures()[:2]
        for side in ("hia", "original_c"):
            changed = copy.deepcopy(current.row)
            changed[side] = None
            with self.assertRaises(ValueError):
                adapter.verify_retained_transition(old.row, changed)
        changed = copy.deepcopy(current.row)
        changed["c_before_roots_hex"] = list(old.spec["case"]["roots_hex"])
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(old.row, changed)


if __name__ == "__main__":
    unittest.main()
