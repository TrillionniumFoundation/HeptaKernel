#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic itimerspec64 ABI, readonly-owner and saved-record contracts.

Every address, allocation and library binding here is handmade data. Fixtures
never call catalog.model, adapter.outcomes, catalog generators, Buffers, FFI,
a compiler or a decoder. The real pure-file verify_row contract under test may
call its normal model internally. These tests are not native observations.
Importing ctypes may initialize the process-scope Python handle; no test loads
a reference/subject library or invokes any native function.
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
import linux_itimerspec64_valid_v1_native_adapter as adapter

MOD = 1 << 64
MASK = MOD - 1
SIGN = 1 << 63
BAD = MOD - 22
PAGE = 4096
NSEC = 1_000_000_000
HIA_NAME = "native_linux_itimerspec64_valid_v1"
C_NAME = "oracle_itimerspec64_valid"
HIA_SIGNATURE = {"entry": HIA_NAME,
                 "parameters": ["void-pointer", "unsigned-size_t64"],
                 "result": "unsigned-u64"}
C_SIGNATURE = {"entry": C_NAME,
               "parameters": ["readonly-itimerspec64-pointer"], "result": "bool"}
WRONG_WITNESSES = (
    ("ignores-interval-seconds", (-1, 0, 0, 0), 32, 1, False),
    ("ignores-interval-nanoseconds", (0, -1, 0, 0), 32, 1, False),
    ("ignores-value-seconds", (0, 0, -1, 0), 32, 1, False),
    ("ignores-value-nanoseconds", (0, 0, 0, -1), 32, 1, False),
    ("nanoseconds-inclusive", (0, NSEC, 0, 0), 32, 1, False),
    ("nanoseconds-low32", (0, 1 << 32, 0, 0), 32, 1, False),
    ("uses-strict-seconds", (9_223_372_036, 0, 0, 0), 32, 0, True),
    ("uses-settod-seconds", (8_277_292_036, 0, 0, 0), 32, 0, True),
    ("true-returns-zero", (0, 0, 0, 0), 32, 0, True),
    ("false-returns-true", (-1, 0, 0, 0), 32, 1, False),
    ("true-returns-wide", (0, 0, 0, 0), 32, 4_294_967_297, True),
    ("accepts-oversize", (0, 0, 0, 0), 33, 1, None),
)
LIBRARIES = {
    "correct": {"kind": "SYNTHETIC_BINDING_ONLY", "file_bytes": 513,
                "file_sha256": "11" * 32},
    "original_c": {"kind": "SYNTHETIC_BINDING_ONLY", "file_bytes": 514,
                   "file_sha256": "22" * 32},
}
for _index, (_name, *_rest) in enumerate(WRONG_WITNESSES):
    LIBRARIES[_name] = {"kind": "SYNTHETIC_BINDING_ONLY", "variant": _name,
                        "file_bytes": 1024 + _index,
                        "file_sha256": ("%02x" % (_index + 3)) * 32}

FIXED_VALIDITY = (
    ("all-zero", (0, 0, 0, 0), True),
    ("one-nanosecond", (0, 1, 0, 1), True),
    ("max-seconds-and-nanos", (SIGN - 1, NSEC - 1, SIGN - 1, NSEC - 1), True),
    ("strict-threshold-is-normal-valid", (9_223_372_036, 0, 9_223_372_036, 0), True),
    ("settod-threshold-is-normal-valid", (8_277_292_036, 0, 8_277_292_036, 0), True),
    ("seconds-above32", (1 << 32, 0, 1 << 32, 0), True),
    ("negative-interval-seconds", (-1, 0, 0, 0), False),
    ("negative-interval-nanos", (0, -1, 0, 0), False),
    ("negative-value-seconds", (0, 0, -1, 0), False),
    ("negative-value-nanos", (0, 0, 0, -1), False),
    ("minimum-interval-seconds", (-SIGN, 0, 0, 0), False),
    ("minimum-value-seconds", (0, 0, -SIGN, 0), False),
    ("minimum-interval-nanos", (0, -SIGN, 0, 0), False),
    ("minimum-value-nanos", (0, 0, 0, -SIGN), False),
    ("interval-nsec-boundary", (0, NSEC, 0, 0), False),
    ("value-nsec-boundary", (0, 0, 0, NSEC), False),
    ("interval-nsec-above-boundary", (0, NSEC + 1, 0, 0), False),
    ("value-nsec-above-boundary", (0, 0, 0, NSEC + 1), False),
    ("interval-nsec-high32", (0, 1 << 32, 0, 0), False),
    ("value-nsec-high32", (0, 0, 0, (1 << 32) + NSEC - 1), False),
    ("raw-seconds-sign-bit", (SIGN, 0, 0, 0), False),
    ("raw-value-seconds-allbits", (0, 0, MASK, 0), False),
    ("maximum-signed-nanoseconds", (0, SIGN - 1, 0, SIGN - 1), False),
    ("all-words-allbits", (MASK, MASK, MASK, MASK), False),
)


def pack_words(values):
    if len(values) != 4 or any(type(value) is not int or not -SIGN <= value <= MASK
                               for value in values):
        raise ValueError("Four exact signed64/raw-u64 words required")
    return b"".join((value % MOD).to_bytes(8, "little") for value in values)


def fixture_validity(owner, offset):
    """Independent unsigned-byte reading; no catalog predicate or signed cast."""
    raw = bytes(owner)[offset:offset + 32]
    if len(raw) != 32:
        raise ValueError("Fixture cannot inspect an incomplete struct")
    values = tuple(int.from_bytes(raw[i:i + 8], "little") for i in (0, 8, 16, 24))
    return ((values[0] & SIGN) == 0 and values[1] < NSEC and
            (values[2] & SIGN) == 0 and values[3] < NSEC)


def fixture_case(label="synthetic-zero", values=(0, 0, 0, 0), *,
                 length=32, offset=3, tail=5, before=None, step=None, updates=None):
    if before is None:
        before = bytearray([0xA7] * (offset + length + tail))
        before[offset:offset + min(length, 32)] = pack_words(values)[:min(length, 32)]
    before = bytes(before)
    if offset < 0 or length < 0 or offset + length > len(before):
        raise ValueError("Synthetic view escapes owner")
    case = {"id": label, "entry": HIA_NAME, "roots_hex": [before.hex()],
            "views": [{"root": 0, "offset": offset, "length": length}]}
    if step is not None:
        case.update(retained_group="synthetic-readonly-owner-history",
                    retained_step=step, caller_updates=copy.deepcopy(updates or []))
    return case


def fixture_spec(case, *, group="ordinary", variant="correct"):
    return {"group": group, "variant": variant, "case": copy.deepcopy(case),
            "alignment_offsets": [] if group == "raw-pointer"
            else [case["views"][0]["offset"]]}


def fixture_updates(owner, updates):
    result = bytearray(owner)
    for item in updates:
        start = item["offset"]
        raw = bytes.fromhex(item["data_hex"])
        if (type(item["root"]) is not int or item["root"] != 0 or
                type(start) is not int or not 0 <= start <= len(result) or
                len(raw) > len(result) - start):
            raise ValueError("Synthetic caller update escapes owner")
        result[start:start + len(raw)] = raw
    return bytes(result)


def independent_c_owner(owner, offset, length):
    result = bytearray(owner)
    result[:offset] = b"\xD3" * offset
    result[offset + length:] = b"\xE4" * (len(result) - offset - length)
    return bytes(result)


def fixture_memory(logical, index, alignment, *, c_reference=False, protected=False, base=None):
    """Only arithmetic and byte strings; never allocate or dereference memory."""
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
    body = base + offset
    pad = (-body - alignment) % 8 if c_reference else 0
    complete = b"\x91" * offset + b"\xC7" * pad + logical + b"\xC7" * (extra - pad)
    if not protected:
        complete += b"\xB1" * 64
    return {"allocation_index": index, "c_reference": c_reference, "raw": False,
            "alignment_offsets": [alignment], "roots": [{
                "role": 0,
                "description": {"base": base, "body_address": body, "offset": offset,
                                "length": length, "bytes": size, "protected": protected,
                                "readonly_mapping": protected,
                                "exact_root_end_prot_none": protected},
                "logical_offset": pad, "logical_bytes": len(logical),
                "complete_hex": complete.hex(),
            }]}


def fixture_logical(memory):
    item = memory["roots"][0]
    start = item["description"]["offset"] + item["logical_offset"]
    return bytes.fromhex(item["complete_hex"])[start:start + item["logical_bytes"]]


def fixture_address(memory):
    item = memory["roots"][0]
    return item["description"]["body_address"] + item["logical_offset"]


def fixture_side(side, memory, argv, value, *, called=True, variant="correct"):
    binding = LIBRARIES[variant if side == "hia" else "original_c"]
    return {"called": called, "entry": HIA_NAME if side == "hia" else C_NAME,
            "signature": copy.deepcopy(HIA_SIGNATURE if side == "hia" else C_SIGNATURE),
            "argv": copy.deepcopy(argv), "before": copy.deepcopy(memory),
            "after": copy.deepcopy(memory), "value": value,
            "library_before": copy.deepcopy(binding), "library_after": copy.deepcopy(binding)}


def fixture(case=None, *, index=5, allocation_index=None, group="ordinary",
            variant="correct", hia_value=None, c_before=None, h_base=None, c_base=None):
    case = fixture_case() if case is None else copy.deepcopy(case)
    spec = fixture_spec(case, group=group, variant=variant)
    generation = index if allocation_index is None else allocation_index
    protected = group == "protected"
    view = case["views"][0]
    h_before = bytes.fromhex(case["roots_hex"][0])
    c_before = independent_c_owner(h_before, view["offset"], view["length"]) if c_before is None else bytes(c_before)
    if len(c_before) != len(h_before):
        raise ValueError("Independent owners must have the same complete logical size")
    called = view["length"] == 32
    correct = int(fixture_validity(h_before, view["offset"])) if called else BAD
    c_value = fixture_validity(c_before, view["offset"]) if called else None
    if hia_value is None:
        hia_value = correct
    hmem = fixture_memory(h_before, generation, view["offset"], protected=protected, base=h_base)
    cmem = fixture_memory(c_before, generation, view["offset"], c_reference=True,
                          protected=protected, base=c_base)
    hargs = [fixture_address(hmem) + view["offset"], view["length"]]
    cargs = [fixture_address(cmem) + view["offset"]] if called else None
    row = {"index": index, "spec": copy.deepcopy(spec), "c_before_roots_hex": [c_before.hex()],
           "hia": fixture_side("hia", hmem, hargs, hia_value, variant=variant),
           "original_c": fixture_side("original_c", cmem, cargs, c_value, called=called)}
    return SimpleNamespace(row=row, spec=spec, index=index, allocation_index=generation,
                           protected=protected, c_before=[c_before.hex()], correct=correct)


def raw_fixture(length=31, *, index=6):
    case = {"id": "synthetic-null", "entry": HIA_NAME, "roots_hex": [], "views": [],
            "lengths": [length], "null_pointer": True, "no_access": True}
    spec = fixture_spec(case, group="raw-pointer")
    memory = {"allocation_index": index, "c_reference": False, "raw": True,
              "alignment_offsets": [], "roots": []}
    side = fixture_side("hia", memory, [0, length], BAD)
    return SimpleNamespace(row={"index": index, "spec": copy.deepcopy(spec),
                                "c_before_roots_hex": None, "hia": side, "original_c": None},
                           spec=spec, index=index, allocation_index=index,
                           protected=True, c_before=None, correct=BAD)


def replace_logical(memory, logical):
    item = memory["roots"][0]
    if len(logical) != item["logical_bytes"]:
        raise ValueError("Synthetic replacement changed physical size")
    raw = bytearray.fromhex(item["complete_hex"])
    start = item["description"]["offset"] + item["logical_offset"]
    raw[start:start + len(logical)] = logical
    item["complete_hex"] = raw.hex()


def corrupt_byte(memory, position):
    raw = bytearray.fromhex(memory["roots"][0]["complete_hex"])
    raw[position] ^= 1
    memory["roots"][0]["complete_hex"] = raw.hex()


def retained_fixtures():
    """Twelve handmade records, retaining each side's own prior bytes."""
    h_owner = bytes.fromhex(fixture_case(offset=7, tail=9)["roots_hex"][0])
    c_owner = bytes.fromhex(fixture_case(values=(1, 0, 2, 0), offset=7, tail=9)["roots_hex"][0])
    c_owner = independent_c_owner(c_owner, 7, 32)
    actions = (
        (32, ()),
        (32, ((15, (NSEC).to_bytes(8, "little")),)),
        (32, ((15, (NSEC - 1).to_bytes(8, "little")),)),
        (32, ((23, (MASK).to_bytes(8, "little")),)),
        (32, ((23, (SIGN - 1).to_bytes(8, "little")),)),
        (31, ()), (32, ()),
        (32, ((0, b"\x10\x20\x30"), (len(h_owner) - 2, b"\x40\x50"))),
        (32, ((31, (MASK).to_bytes(8, "little")),)),
        (32, ((31, (NSEC - 1).to_bytes(8, "little")),)),
        (32, ((7, pack_words((SIGN - 1, 0, SIGN - 1, 0))),)),
        (32, ((7, (SIGN).to_bytes(8, "little")),)),
    )
    result = []
    for step, (length, changes) in enumerate(actions):
        updates = [{"root": 0, "offset": start, "data_hex": raw.hex()} for start, raw in changes]
        h_owner = fixture_updates(h_owner, updates)
        c_owner = fixture_updates(c_owner, updates)
        case = fixture_case("synthetic-retained-%02d" % step, length=length, offset=7,
                            before=h_owner, step=step, updates=updates)
        result.append(fixture(case, index=400 + step, allocation_index=61,
                              group="persistent", c_before=c_owner))
    return result


class NativeContractTests(unittest.TestCase):
    def setUp(self):
        forbidden = (
            (adapter, "Buffers"), (adapter.transport, "Allocation"),
            (adapter.audit, "deny_subject_execution"), (subprocess, "Popen"),
            (C, "CDLL"), (C, "PyDLL"), (C, "CFUNCTYPE"),
            (C, "string_at"), (C, "memmove"), (C, "memset"), (C, "cast"),
        )
        for owner, name in forbidden:
            patcher = mock.patch.object(owner, name, side_effect=AssertionError(
                "Synthetic contracts forbid native allocation/process/FFI: " + name))
            patcher.start()
            self.addCleanup(patcher.stop)
        for name in ("cases", "protected_cases", "raw_pointer_cases", "persistent_cases", "variants", "plan"):
            patcher = mock.patch.object(adapter.catalog, name, side_effect=AssertionError(
                "Synthetic fixtures must not use catalog generators: " + name))
            patcher.start()
            self.addCleanup(patcher.stop)

    def verify(self, item, row=None, *, c_before=None):
        return adapter.verify_row(
            item.row if row is None else row, item.spec, item.index, LIBRARIES,
            item.c_before if c_before is None else c_before,
            protected=item.protected, allocation_index=item.allocation_index)

    def reject(self, item, row, *, c_before=None):
        with self.assertRaises((ValueError, TypeError, KeyError)):
            self.verify(item, row, c_before=c_before)

    def test_fixture_generation_is_independent_of_catalog_answers(self):
        with mock.patch.object(adapter.catalog, "model", side_effect=AssertionError("fixture model use")), \
                mock.patch.object(adapter, "outcomes", side_effect=AssertionError("fixture outcomes use")):
            for label, values, expected in FIXED_VALIDITY:
                item = fixture(fixture_case(label, values))
                self.assertIs(item.row["original_c"]["value"], expected)
                self.assertEqual(item.row["hia"]["value"], int(expected))
            self.assertEqual(len(retained_fixtures()), 12)
            self.assertIsNone(raw_fixture(MASK).row["original_c"])
            for name, values, length, result, _ in WRONG_WITNESSES:
                item = fixture(fixture_case(name, values, length=length),
                               group="incorrect", variant=name, hia_value=result)
                self.assertEqual(item.row["hia"]["value"], result)

    def test_exact_signatures_and_ctypes_have_genuine_bool(self):
        self.assertEqual(adapter.signature("hia"), HIA_SIGNATURE)
        self.assertEqual(adapter.signature("original_c"), C_SIGNATURE)
        self.assertEqual(adapter.ctypes_signature("hia"), ([C.c_void_p, C.c_uint64], C.c_uint64))
        self.assertEqual(adapter.ctypes_signature("original_c"), ([C.c_void_p], C.c_bool))
        self.assertEqual(adapter.hia_exports(), {HIA_NAME: {"parameters": [6]}})
        self.assertEqual(adapter.c_exports(), {C_NAME: ([C.c_void_p], C.c_bool)})
        self.assertEqual(adapter.operation(fixture_case()), "valid")
        for side, operation in (("c", "valid"), ("hia", "unknown"), ("original_c", "to_tm")):
            with self.assertRaises(ValueError):
                adapter.signature(side, operation)

    def test_function_declarations_are_exact_without_invocation(self):
        for side, parameters, result in (
                ("hia", [C.c_void_p, C.c_uint64], C.c_uint64),
                ("original_c", [C.c_void_p], C.c_bool)):
            function = SimpleNamespace(argtypes=list(parameters), restype=result)
            adapter.verify_function(function, side)
            for bad_parameters, bad_result in (
                    (tuple(parameters), result), ([], result),
                    (list(parameters) + [C.c_uint32], result),
                    (list(parameters), C.c_ubyte),
                    (list(parameters), None)):
                with self.assertRaises(ValueError):
                    adapter.verify_function(SimpleNamespace(argtypes=bad_parameters,
                                                            restype=bad_result), side)

    def test_full_hia_word_and_actual_bool_are_not_interchangeable(self):
        for value in (0, 1, 4_294_967_297, MASK):
            observed = adapter.typed_return("hia", "valid", value)
            self.assertIs(type(observed), int)
            self.assertEqual(observed, value)
        for value in (False, True, 1.0, -1, MOD, None, "1"):
            with self.assertRaises(ValueError):
                adapter.typed_return("hia", "valid", value)
        for value in (False, True):
            self.assertIs(adapter.typed_return("original_c", "valid", value), value)
        for value in (0, 1, 1.0, MASK, None, "true"):
            with self.assertRaises(ValueError):
                adapter.typed_return("original_c", "valid", value)

    def test_argument_words_use_actual_root_plus_offset_and_one_C_pointer(self):
        case = fixture_case(offset=3)
        self.assertEqual(adapter.argument_words("hia", case, {0: 0x1005}), [0x1008, 32])
        self.assertEqual(adapter.argument_words("original_c", case, {0: 0x1005}), [0x1008])
        self.assertIsNone(adapter.argument_words("original_c", case, {}, called=False))
        raw = raw_fixture(MASK).spec["case"]
        self.assertEqual(adapter.argument_words("hia", raw, {}, raw=True), [0, MASK])
        with self.assertRaises(ValueError):
            adapter.argument_words("original_c", raw, {}, raw=True, called=False)
        for kwargs in ({"raw": 0}, {"called": 1}):
            with self.assertRaises(ValueError):
                adapter.argument_words("hia", case, {0: 0x1005}, **kwargs)

    def test_pointer_addition_root_type_alignment_and_C_extent_are_checked(self):
        case = fixture_case(offset=3)
        self.assertEqual(adapter.argument_words("hia", case, {0: 0x1000}), [0x1003, 32])
        with self.assertRaises(ValueError):
            adapter.argument_words("original_c", case, {0: 0x1000})
        for addresses in ({}, {False: 0x1005}, {0: 0}, {0: MASK}, {0: True},
                          {0: 0x1005, 1: 0x2000}):
            with self.assertRaises(ValueError):
                adapter.argument_words("hia", case, addresses)
        for length in (0, 31, 33):
            with self.assertRaises(ValueError):
                adapter.argument_words("original_c", fixture_case(length=length, offset=3),
                                       {0: 0x1005})
        bad = fixture_case()
        bad["views"][0]["root"] = False
        with self.assertRaises(ValueError):
            adapter.argument_words("hia", bad, {0: 0x1005})

    def test_literal_fullwidth_validity_vectors_and_readonly_records(self):
        for label, values, expected in FIXED_VALIDITY:
            item = fixture(fixture_case(label, values))
            result = self.verify(item)
            self.assertIs(item.row["original_c"]["value"], expected)
            self.assertEqual(item.row["hia"]["value"], int(expected))
            self.assertIs(result["correct"]["original_c_return"], expected)
            self.assertEqual(result["correct"]["return_u64"], int(expected))
            for side in ("hia", "original_c"):
                self.assertEqual(item.row[side]["before"], item.row[side]["after"])

    def test_every_refused_resident_shape_keeps_whole_owners_and_skips_C(self):
        for length in (0, 1, 7, 8, 15, 16, 23, 24, 31, 33, 40, 64, 4096):
            item = fixture(fixture_case("refused", (-1, -1, -1, -1),
                                        length=length, offset=3, tail=5))
            result = self.verify(item)
            self.assertEqual(item.row["hia"]["value"], BAD)
            self.assertIs(item.row["original_c"]["called"], False)
            self.assertIsNone(item.row["original_c"]["argv"])
            self.assertIsNone(item.row["original_c"]["value"])
            self.assertIs(result["correct"]["original_c_admitted"], False)
            for side in ("hia", "original_c"):
                self.assertEqual(item.row[side]["before"], item.row[side]["after"])

    def test_resident_skipped_C_requires_none_arguments_and_return(self):
        item = fixture(fixture_case(length=31))
        for field, value in (("called", 0), ("called", True), ("argv", []),
                             ("argv", [0]), ("value", False), ("value", 0)):
            bad = copy.deepcopy(item.row)
            bad["original_c"][field] = value
            self.reject(item, bad)
        bad = copy.deepcopy(item.row)
        bad["original_c"] = None
        self.reject(item, bad)

    def test_raw_NULL_refusals_keep_no_C_record_or_physical_owner(self):
        for length in (0, 1, 31, 33, (1 << 32) - 1, 1 << 32,
                       (1 << 32) + 32, SIGN - 1, SIGN, SIGN + 32, MASK):
            item = raw_fixture(length)
            result = self.verify(item)
            self.assertEqual(item.row["hia"]["argv"], [0, length])
            self.assertEqual(item.row["hia"]["value"], BAD)
            self.assertIsNone(result["c_expected"])
            self.assertIsNone(item.row["original_c"])
            self.assertIsNone(item.row["c_before_roots_hex"])
            self.assertEqual(item.row["hia"]["before"]["roots"], [])
        for length in (32, True, 32.0, -1, MOD):
            item = raw_fixture(length)
            self.reject(item, item.row)

    def test_raw_NULL_saved_record_cannot_invent_an_owner_or_C_side(self):
        item = raw_fixture()
        for field, value in (("original_c", {"called": False}),
                             ("c_before_roots_hex", [])):
            bad = copy.deepcopy(item.row)
            bad[field] = value
            self.reject(item, bad)
        for field, value in (("allocation_index", True), ("c_reference", True),
                             ("raw", 1), ("alignment_offsets", [0]),
                             ("roots", [{}])):
            bad = copy.deepcopy(item.row)
            bad["hia"]["before"][field] = value
            self.reject(item, bad)
        bad = copy.deepcopy(item.row)
        bad["hia"]["argv"][0] = 4096
        self.reject(item, bad)

    def test_twelve_returning_controls_use_literal_unmasked_witnesses(self):
        for name, values, length, expected_hia, expected_c in WRONG_WITNESSES:
            item = fixture(fixture_case(name, values, length=length),
                           group="incorrect", variant=name, hia_value=expected_hia)
            result = self.verify(item)
            self.assertEqual(item.row["hia"]["value"], expected_hia)
            self.assertIs(item.row["original_c"]["value"], expected_c)
            self.assertEqual(result["wanted"]["return_u64"], expected_hia)
            self.assertNotEqual(result["wanted"]["return_u64"],
                                result["correct"]["return_u64"])
        wide = fixture(fixture_case(), group="incorrect",
                       variant="true-returns-wide", hia_value=4_294_967_297)
        self.verify(wide)
        for masked in (1, True, 1.0):
            bad = copy.deepcopy(wide.row)
            bad["hia"]["value"] = masked
            self.reject(wide, bad)

    def test_correct_record_rejects_HIA_bool_float_and_wide_result(self):
        item = fixture()
        for value in (True, False, 1.0, 4_294_967_297, -1, MOD, None):
            bad = copy.deepcopy(item.row)
            bad["hia"]["value"] = value
            self.reject(item, bad)
        for value in (1, 0, 1.0, 4_294_967_297, None):
            bad = copy.deepcopy(item.row)
            bad["original_c"]["value"] = value
            self.reject(item, bad)

    def test_saved_index_schema_and_complete_spec_are_bound(self):
        item = fixture()
        for value in (True, 5.0, -1, item.index + 1):
            bad = copy.deepcopy(item.row)
            bad["index"] = value
            self.reject(item, bad)
        bad = copy.deepcopy(item.row)
        bad["extra"] = "unbound"
        self.reject(item, bad)
        bad = copy.deepcopy(item.row)
        bad["spec"]["case"]["id"] += "-changed"
        self.reject(item, bad)
        bad = copy.deepcopy(item.row)
        bad["spec"]["alignment_offsets"] = [3.0]
        self.reject(item, bad)

    def test_side_schema_true_signature_and_sealed_libraries_are_bound(self):
        item = fixture()
        for side in ("hia", "original_c"):
            for field, value in (("called", 1), ("entry", "wrong_entry"),
                                 ("signature", {}), ("argv", [])):
                bad = copy.deepcopy(item.row)
                bad[side][field] = value
                self.reject(item, bad)
            for field in ("library_before", "library_after"):
                bad = copy.deepcopy(item.row)
                bad[side][field]["file_bytes"] += 1
                self.reject(item, bad)
            bad = copy.deepcopy(item.row)
            bad[side]["unexpected"] = 0
            self.reject(item, bad)
        bad = copy.deepcopy(item.row)
        bad["original_c"]["signature"]["result"] = "unsigned-u64"
        self.reject(item, bad)

    def test_saved_arguments_preserve_full_lengths_and_real_pointer(self):
        item = fixture()
        for side, replacements in (
                ("hia", ([item.row["hia"]["argv"][0], 32.0],
                         [item.row["hia"]["argv"][0], True],
                         [item.row["hia"]["argv"][0] + 1, 32],
                         [item.row["hia"]["argv"][0], (1 << 32) + 32])),
                ("original_c", ([item.row["original_c"]["argv"][0] + 1],
                                [float(item.row["original_c"]["argv"][0])],
                                [item.row["original_c"]["argv"][0], 32]))):
            for arguments in replacements:
                bad = copy.deepcopy(item.row)
                bad[side]["argv"] = arguments
                self.reject(item, bad)

    def test_physical_geometry_covers_offsets_owners_and_protected_pages(self):
        for protected in (False, True):
            for offset in range(8):
                case = fixture_case(offset=offset, tail=5)
                item = fixture(case, group="protected" if protected else "ordinary")
                self.verify(item)
                for side, c_reference, logical in (
                        ("hia", False, case["roots_hex"]),
                        ("original_c", True, item.c_before)):
                    memory = item.row[side]["before"]
                    addresses, spans = adapter.verify_memory(
                        memory, case, logical, item.allocation_index,
                        protected=protected, c_reference=c_reference, raw=False,
                        alignment_offsets=[offset])
                    desc = memory["roots"][0]["description"]
                    self.assertEqual(addresses, {0: fixture_address(memory)})
                    expected_span = ((desc["base"] - PAGE,
                                      desc["base"] + desc["bytes"] + PAGE)
                                     if protected else
                                     (desc["base"], desc["base"] + desc["bytes"]))
                    self.assertEqual(spans, [expected_span])
                    self.assertIs(desc["readonly_mapping"], protected)
                    self.assertIs(desc["exact_root_end_prot_none"], protected)
                self.assertEqual(item.row["original_c"]["argv"][0] % 8, 0)
        for length in (0, 31, 32, 33):
            self.verify(fixture(fixture_case(length=length, offset=0, tail=0),
                                group="protected"))

    def test_original_C_seven_byte_projection_and_actual_alignment_are_bound(self):
        item = fixture(fixture_case(offset=7))
        memory = item.row["original_c"]["before"]
        root = memory["roots"][0]
        self.assertEqual(root["description"]["length"], root["logical_bytes"] + 7)
        self.assertEqual((fixture_address(memory) + 7) % 8, 0)
        for field, value in (("logical_offset", root["logical_offset"] + 1),
                             ("logical_bytes", root["logical_bytes"] - 1)):
            bad = copy.deepcopy(item.row)
            bad["original_c"]["before"]["roots"][0][field] = value
            self.reject(item, bad)
        bad = copy.deepcopy(item.row)
        root = bad["original_c"]["after"]["roots"][0]
        pad = root["logical_offset"]
        position = root["description"]["offset"] if pad else (
            root["description"]["offset"] + root["logical_bytes"])
        corrupt_byte(bad["original_c"]["after"], position)
        self.reject(item, bad)

    def test_memory_integer_metadata_rejects_bool_and_float_aliases(self):
        item = fixture()
        for side in ("hia", "original_c"):
            for field, value in (("allocation_index", True), ("allocation_index", 5.0)):
                bad = copy.deepcopy(item.row)
                bad[side]["before"][field] = value
                self.reject(item, bad)
            for field, value in (("role", False), ("logical_offset", False),
                                 ("logical_bytes", 40.0)):
                bad = copy.deepcopy(item.row)
                bad[side]["before"]["roots"][0][field] = value
                self.reject(item, bad)
            for field in ("base", "body_address", "offset", "length", "bytes"):
                bad = copy.deepcopy(item.row)
                desc = bad[side]["before"]["roots"][0]["description"]
                desc[field] = float(desc[field])
                self.reject(item, bad)

    def test_every_whole_owner_canary_and_readonly_byte_is_preserved(self):
        item = fixture()
        for side in ("hia", "original_c"):
            memory = item.row[side]["after"]
            root = memory["roots"][0]
            logical_start = root["description"]["offset"] + root["logical_offset"]
            positions = (0, root["description"]["offset"] - 1, logical_start,
                         logical_start + root["logical_bytes"] - 1,
                         root["description"]["bytes"] - 1)
            for position in positions:
                bad = copy.deepcopy(item.row)
                corrupt_byte(bad[side]["after"], position)
                self.reject(item, bad)
            bad = copy.deepcopy(item.row)
            bad[side]["after"]["roots"][0]["description"]["base"] += 4096
            self.reject(item, bad)

    def test_mapping_readonly_and_end_guard_claims_are_exact_booleans(self):
        for protected in (False, True):
            item = fixture(group="protected" if protected else "ordinary")
            for side in ("hia", "original_c"):
                for field in ("protected", "readonly_mapping", "exact_root_end_prot_none"):
                    for value in (not protected, int(protected)):
                        bad = copy.deepcopy(item.row)
                        bad[side]["before"]["roots"][0]["description"][field] = value
                        self.reject(item, bad)
        for base in (PAGE, 0x100001, MOD - PAGE):
            item = fixture(group="protected", h_base=base)
            self.reject(item, item.row)

    def test_disjointness_includes_complete_physical_spans_and_both_guards(self):
        ordinary = fixture(h_base=0x100000, c_base=0x100080)
        self.reject(ordinary, ordinary.row)
        protected = fixture(group="protected", h_base=0x100000, c_base=0x102000)
        h = protected.row["hia"]["before"]["roots"][0]["description"]
        c = protected.row["original_c"]["before"]["roots"][0]["description"]
        self.assertLessEqual(h["base"] + h["bytes"], c["base"])
        # Accessible pages are disjoint, but the two complete guard spans overlap.
        self.assertGreater(h["base"] + h["bytes"] + PAGE, c["base"] - PAGE)
        self.reject(protected, protected.row)
        self.verify(fixture(group="protected", h_base=0x100000, c_base=0x103000))

    def test_complete_memory_schema_and_owner_inventory_are_fixed(self):
        item = fixture()
        for side in ("hia", "original_c"):
            bad = copy.deepcopy(item.row)
            bad[side]["before"]["extra"] = 0
            self.reject(item, bad)
            bad = copy.deepcopy(item.row)
            bad[side]["before"]["roots"].append(copy.deepcopy(bad[side]["before"]["roots"][0]))
            self.reject(item, bad)
            bad = copy.deepcopy(item.row)
            bad[side]["before"]["roots"][0]["description"]["extra"] = 0
            self.reject(item, bad)
            bad = copy.deepcopy(item.row)
            bad[side]["before"]["roots"][0]["complete_hex"] += "00"
            self.reject(item, bad)
            bad = copy.deepcopy(item.row)
            bad[side]["before"]["c_reference"] = not (side == "original_c")
            self.reject(item, bad)

    def test_actual_C_before_owner_is_bound_separately_from_HIA(self):
        item = fixture(fixture_case(offset=7, tail=9))
        self.assertNotEqual(item.c_before, item.spec["case"]["roots_hex"])
        self.verify(item)
        bad = copy.deepcopy(item.row)
        bad["c_before_roots_hex"] = list(item.spec["case"]["roots_hex"])
        self.reject(item, bad)
        for when in ("before", "after"):
            bad = copy.deepcopy(item.row)
            replace_logical(bad["original_c"][when],
                            bytes.fromhex(item.spec["case"]["roots_hex"][0]))
            self.reject(item, bad)
        # A different real C state that changes validity cannot be hidden by
        # giving it a self-consistent independent owner record.
        different = bytearray.fromhex(item.c_before[0])
        different[7:15] = (MASK).to_bytes(8, "little")
        divergent = fixture(item.spec["case"], c_before=different)
        self.reject(divergent, divergent.row)

    def test_twelve_retained_rows_keep_eleven_actual_side_transitions(self):
        items = retained_fixtures()
        expected = (1, 0, 1, 0, 1, BAD, 1, 1, 0, 1, 1, 0)
        self.assertEqual(len(items), 12)
        for index, item in enumerate(items):
            self.verify(item)
            self.assertEqual(item.row["hia"]["value"], expected[index])
            self.assertNotEqual(item.c_before, item.spec["case"]["roots_hex"])
            for side in ("hia", "original_c"):
                self.assertEqual(item.row[side]["before"], item.row[side]["after"])
                self.assertEqual(item.row[side]["before"]["allocation_index"], 61)
            if index:
                adapter.verify_retained_transition(items[index - 1].row, item.row)
                for side in ("hia", "original_c"):
                    expected_owner = fixture_updates(
                        fixture_logical(items[index - 1].row[side]["after"]),
                        item.spec["case"]["caller_updates"])
                    self.assertEqual(fixture_logical(item.row[side]["before"]), expected_owner)
        self.assertIs(items[5].row["original_c"]["called"], False)
        self.assertIsNone(items[5].row["original_c"]["argv"])
        self.assertEqual(items[5].row["original_c"]["before"],
                         items[5].row["original_c"]["after"])

    def test_retained_C_cannot_be_reset_to_the_other_sides_owner(self):
        items = retained_fixtures()
        previous, current = items[0], items[1]
        bad = copy.deepcopy(current.row)
        reset = bytes.fromhex(current.spec["case"]["roots_hex"][0])
        for when in ("before", "after"):
            replace_logical(bad["original_c"][when], reset)
        bad["c_before_roots_hex"] = [reset.hex()]
        # The independent row is internally valid; continuation must still
        # compare this C owner with its own prior C after-state.
        self.verify(current, bad, c_before=[reset.hex()])
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(previous.row, bad)

    def test_retained_caller_updates_must_apply_to_each_previous_actual_owner(self):
        items = retained_fixtures()
        previous, current = items[6], items[7]
        old_c = fixture_logical(previous.row["original_c"]["after"])
        bad = copy.deepcopy(current.row)
        for when in ("before", "after"):
            replace_logical(bad["original_c"][when], old_c)
        bad["c_before_roots_hex"] = [old_c.hex()]
        self.verify(current, bad, c_before=[old_c.hex()])
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(previous.row, bad)
        # The refused step retains its actual owner too; no-call is not a reset.
        previous, current = items[4], items[5]
        bad = copy.deepcopy(current.row)
        replacement = bytearray.fromhex(current.c_before[0])
        replacement[0] ^= 1
        for when in ("before", "after"):
            replace_logical(bad["original_c"][when], replacement)
        bad["c_before_roots_hex"] = [bytes(replacement).hex()]
        self.verify(current, bad, c_before=[bytes(replacement).hex()])
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(previous.row, bad)

    def test_retained_actual_allocation_and_address_cannot_move(self):
        items = retained_fixtures()
        previous, current = items[1], items[2]
        for changes in ({"h_base": 0x500000}, {"c_base": 0x700000}):
            moved = fixture(current.spec["case"], index=current.index,
                            allocation_index=current.allocation_index, group="persistent",
                            c_before=bytes.fromhex(current.c_before[0]), **changes)
            self.verify(moved)
            with self.assertRaises(ValueError):
                adapter.verify_retained_transition(previous.row, moved.row)

    def test_retained_sequence_alignment_and_library_identity_are_bound(self):
        items = retained_fixtures()
        previous, current = items[0], items[1]
        for field, value in (("retained_group", "other"), ("retained_step", True),
                             ("retained_step", 3)):
            bad = copy.deepcopy(current.row)
            bad["spec"]["case"][field] = value
            with self.assertRaises(ValueError):
                adapter.verify_retained_transition(previous.row, bad)
        bad = copy.deepcopy(current.row)
        bad["index"] += 1
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(previous.row, bad)
        bad = copy.deepcopy(current.row)
        bad["spec"]["alignment_offsets"] = [0]
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(previous.row, bad)
        for side in ("hia", "original_c"):
            bad = copy.deepcopy(current.row)
            bad[side]["library_before"]["file_bytes"] += 1
            with self.assertRaises(ValueError):
                adapter.verify_retained_transition(previous.row, bad)

    def test_explicit_caller_updates_are_canonical_bounded_exact_records(self):
        owner = "0011223344556677"
        self.assertEqual(adapter.updated_roots([owner], []), [owner])
        self.assertEqual(adapter.updated_roots([owner], [
            {"root": 0, "offset": 1, "data_hex": "ab"},
            {"root": 0, "offset": 8, "data_hex": ""},
        ]), ["00ab223344556677"])
        bad_updates = (
            [{"root": False, "offset": 0, "data_hex": "00"}],
            [{"root": 1, "offset": 0, "data_hex": "00"}],
            [{"root": 0, "offset": True, "data_hex": "00"}],
            [{"root": 0, "offset": -1, "data_hex": "00"}],
            [{"root": 0, "offset": 8, "data_hex": "00"}],
            [{"root": 0, "offset": 0, "data_hex": "AB"}],
            [{"root": 0, "offset": 0, "data_hex": "a b"}],
            [{"root": 0, "offset": 0, "data_hex": "00", "extra": 1}],
        )
        for updates in bad_updates:
            with self.assertRaises((ValueError, TypeError)):
                adapter.updated_roots([owner], updates)
        with self.assertRaises(ValueError):
            adapter.updated_roots(["AABB"], [])

    def test_field_readback_uses_all_four_original_eight_byte_offsets(self):
        values = (SIGN - 1, NSEC - 1, 1 << 32, 1)
        item = fixture(fixture_case(values=values, offset=7, tail=9))
        expected = {
            "interval_seconds": (SIGN - 1).to_bytes(8, "little").hex(),
            "interval_nanoseconds": (NSEC - 1).to_bytes(8, "little").hex(),
            "value_seconds": (1 << 32).to_bytes(8, "little").hex(),
            "value_nanoseconds": (1).to_bytes(8, "little").hex(),
        }
        for side in ("hia", "original_c"):
            self.assertEqual(adapter.fields_from_memory(item.row[side]["after"],
                                                        item.spec["case"]), expected)
        short = fixture(fixture_case(length=31))
        with self.assertRaises(ValueError):
            adapter.fields_from_memory(short.row["hia"]["after"], short.spec["case"])

    def test_worker_group_and_protection_are_bound_to_complete_spec(self):
        item = fixture()
        with self.assertRaises(ValueError):
            adapter.verify_row(item.row, item.spec, item.index, LIBRARIES, item.c_before,
                               protected=True, allocation_index=item.allocation_index)
        with self.assertRaises(ValueError):
            adapter.verify_row(item.row, item.spec, item.index, LIBRARIES, item.c_before,
                               protected=0, allocation_index=item.allocation_index)
        bad_spec = copy.deepcopy(item.spec)
        bad_spec["extra"] = 0
        bad = copy.deepcopy(item.row)
        bad["spec"] = bad_spec
        with self.assertRaises(ValueError):
            adapter.verify_row(bad, bad_spec, item.index, LIBRARIES, item.c_before)
        bad_spec = copy.deepcopy(item.spec)
        bad_spec["group"] = "unknown"
        bad = copy.deepcopy(item.row)
        bad["spec"] = bad_spec
        with self.assertRaises(ValueError):
            adapter.verify_row(bad, bad_spec, item.index, LIBRARIES, item.c_before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
