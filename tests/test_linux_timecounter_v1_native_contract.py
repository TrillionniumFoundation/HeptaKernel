#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic timecounter transport/record contracts; never native observations.

All addresses, library bindings, memory descriptions and rows below are handmade
fixtures. No Buffers/Allocation, original-C function, HIA function, compiler or
decoder is invoked. The fixture arithmetic is separate from catalog.model and
adapter.outcomes. Root arranges the first execution of this test source.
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
import linux_timecounter_v1_native_adapter as adapter

MOD = 1 << 64
MASK = MOD - 1
U32 = (1 << 32) - 1
BAD = MOD - 22
MAX_VIEW = (1 << 63) - 1
PAGE = 4096
OPS = ("init", "read", "cyc2time")
HIA_NAMES = {op: "native_linux_timecounter_" + op + "_v1" for op in OPS}
C_NAMES = {op: "oracle_timecounter_" + op for op in OPS}
HIA_PARAMETERS = {
    "init": ["const-void-pointer", "unsigned-size_t64", "void-pointer", "unsigned-size_t64"],
    "read": ["void-pointer", "unsigned-size_t64", "void-pointer", "unsigned-size_t64", "unsigned-u64"],
    "cyc2time": ["const-void-pointer", "unsigned-size_t64", "void-pointer", "unsigned-size_t64", "unsigned-u64"],
}
C_PARAMETERS = {
    "init": ["const-void-pointer", "void-pointer", "void-pointer"],
    "read": ["void-pointer", "unsigned-long-long64", "void-pointer"],
    "cyc2time": ["const-void-pointer", "unsigned-long-long64", "void-pointer"],
}
WIDE_VARIANTS = ("query-wide-success-status", "query-result-plus-u32-limit")
LIBRARIES = {
    name: {
        "file_bytes": 512 + index,
        "file_sha256": format(index + 1, "064x"),
        "text_bytes": 256 + index,
        "text_sha256": format(index + 17, "064x"),
        "seals": 15,
    }
    for index, name in enumerate(("correct", *WIDE_VARIANTS, "original_c"))
}


def pack(*values):
    for value in values:
        if type(value) is not int or not 0 <= value <= MASK:
            raise ValueError("Synthetic fixture word must be exact u64")
    return b"".join(value.to_bytes(8, "little") for value in values)


def unpack(raw):
    if len(raw) % 8:
        raise ValueError("Synthetic fixture word extent")
    return [sum(raw[at + byte] << (byte * 8) for byte in range(8))
            for at in range(0, len(raw), 8)]


def request(mask=255, mult=1, shift=2, now=0, nsec=100):
    return pack(mask, mult, shift, now, nsec)


def state(mask=255, mult=1, shift=2, last=0, nsec=100, frac=0):
    return pack(1, mask, mult, shift, last, nsec, (1 << shift) - 1, frac)


def replace_word(raw, index, value):
    result = bytearray(raw)
    result[index * 8:index * 8 + 8] = pack(value)
    return bytes(result)


def two_owner_case(operation, first=None, second=None, *, cycle=0, lengths=None):
    if first is None:
        first = request() if operation == "init" else state()
    if second is None:
        second = b"\xA5" * (64 if operation == "init" else 8)
    lengths = (len(first), len(second)) if lengths is None else lengths
    roots = [(b"\x41" * 3 + first + b"\xE1" * 9).hex(),
             (b"\x42" * 5 + second + b"\xE2" * 11).hex()]
    return {
        "id": "synthetic-" + operation,
        "label": "synthetic-" + operation,
        "operation": operation,
        "entry": HIA_NAMES[operation],
        "roots_hex": roots,
        "views": [{"root": 0, "offset": 3, "length": lengths[0]},
                  {"root": 1, "offset": 5, "length": lengths[1]}],
        "cycle": cycle,
    }


def specification(case, *, group="ordinary", variant="correct", offsets=None):
    if offsets is None:
        offsets = [3, 5] if "roots_hex" in case else []
    return {"group": group, "variant": variant,
            "case": copy.deepcopy(case), "alignment_offsets": list(offsets)}


def fixture_updates(roots_hex, updates):
    result = [bytearray.fromhex(raw) for raw in roots_hex]
    for update in updates:
        raw = bytes.fromhex(update["bytes_hex"])
        at = update["offset"]
        owner = result[update["root"]]
        if not 0 <= at <= len(owner) or len(raw) > len(owner) - at:
            raise ValueError("Synthetic caller update outside owner")
        owner[at:at + len(raw)] = raw
    return [bytes(raw).hex() for raw in result]


def _put(roots, view, relative_offset, raw):
    at = view["offset"] + relative_offset
    roots[view["root"]][at:at + len(raw)] = raw


def _product64(cycles, mult):
    return (((cycles & U32) * mult) + (((cycles >> 32) * mult) << 32)) % MOD


def fixture_outcome(case, roots_hex):
    """Handwritten original integer/owner contract, not the adapter's model."""
    op = case["operation"]
    roots = [bytearray.fromhex(raw) for raw in roots_hex]
    answer = {"admitted": False, "status": BAD, "roots": list(roots_hex),
              "timestamp": None, "trace_words": None}
    first, second = case["views"]
    minima = (40, 64) if op == "init" else (64, 8)
    if any(not low <= view["length"] <= MAX_VIEW
           for low, view in zip(minima, (first, second), strict=True)):
        return answer
    count = 40 if op == "init" else 64
    raw = roots[first["root"]][first["offset"]:first["offset"] + count]
    words = unpack(raw)
    if op == "init":
        mask, raw_mult, raw_shift, now, nsec = words
        mult, shift = raw_mult % (1 << 32), raw_shift % (1 << 32)
        if shift >= 64:
            return answer
        _put(roots, second, 0, pack(1, mask, mult, shift, now, nsec,
                                    (1 << shift) - 1, 0))
        trace = [1, now]
    else:
        version, mask, mult, shift, last, nsec, fraction_mask, fraction = words
        if (version != 1 or mult > U32 or shift >= 64
                or fraction_mask != (1 << shift) - 1 or fraction > fraction_mask):
            return answer
        now = case["cycle"]
        delta = ((now + MOD - last) % MOD) & mask
        if op == "cyc2time" and 2 * delta > mask:
            back = ((last + MOD - now) % MOD) & mask
            numerator = (_product64(back, mult) + MOD - fraction) % MOD
            timestamp = (nsec + MOD - numerator // (1 << shift)) % MOD
        else:
            numerator = (_product64(delta, mult) + fraction) % MOD
            whole, remainder = divmod(numerator, 1 << shift)
            timestamp = (nsec + whole) % MOD
            if op == "read":
                _put(roots, first, 56, pack(remainder))
                _put(roots, first, 32, pack(now))
                _put(roots, first, 40, pack(timestamp))
        _put(roots, second, 0, pack(timestamp))
        answer["timestamp"] = timestamp
        trace = [1, now] if op == "read" else [0, 0]
    answer.update(admitted=True, status=0,
                  roots=[bytes(raw).hex() for raw in roots], trace_words=trace)
    return answer


def fixture_signature(side, operation):
    if side == "hia":
        return {"entry": HIA_NAMES[operation],
                "parameters": list(HIA_PARAMETERS[operation]), "result": "unsigned-u64"}
    return {"entry": C_NAMES[operation], "parameters": list(C_PARAMETERS[operation]),
            "result": "void" if operation == "init" else "unsigned-long-long64"}


def _readonly(case, role, c_reference, protected):
    if not protected:
        return False
    first = case["views"][0]["root"]
    if not c_reference:
        return role == first and case["operation"] in ("init", "cyc2time")
    active = ({view["root"] for view in case["views"]}
              if case["operation"] == "init" else {first})
    return role not in active or (role == first and case["operation"] in ("init", "cyc2time"))


def fixture_memory(case, logical_roots, allocation_index, *, c_reference=False,
                   protected=False, offsets=None, trace_hex=None):
    """Describe virtual addresses and all bytes; allocate no native memory."""
    raw = "null_pointer" in case
    offsets = [] if raw else list(offsets)
    result = {"allocation_index": allocation_index, "c_reference": c_reference,
              "raw": raw, "alignment_offsets": offsets, "roots": [], "trace": None}
    if raw:
        if c_reference:
            raise ValueError("No synthetic raw C allocation")
        return result
    base_start = 0x22000000 if c_reference else 0x11000000
    entries = [(role, bytes.fromhex(value), offsets[role], False)
               for role, value in enumerate(logical_roots)]
    if c_reference:
        trace = bytes.fromhex(trace_hex)
        if len(trace) != 16:
            raise ValueError("Synthetic trace has exactly sixteen bytes")
        entries.append((len(logical_roots), trace, 0, True))
    for role, logical, alignment_offset, is_trace in entries:
        base = base_start + role * 0x40000
        length = len(logical) + (7 if c_reference else 0)
        if protected:
            size = max(PAGE, ((length + 64 + PAGE - 1) // PAGE) * PAGE)
            offset = size - length
        else:
            offset = 64 + (allocation_index * 3 + role * 5) % 16
            size = offset + length + 64
        body_address = base + offset
        pad = (-body_address - alignment_offset) % 8 if c_reference else 0
        payload = b"\xC7" * pad + logical + b"\xC7" * (length - pad - len(logical))
        complete = bytes([0x91 + role]) * offset + payload
        if not protected:
            complete += bytes([0xB1 + role]) * 64
        description = {
            "base": base, "body_address": body_address, "offset": offset,
            "length": length, "bytes": size, "protected": protected,
            "readonly_mapping": False if is_trace else _readonly(case, role, c_reference, protected),
            "exact_root_end_prot_none": protected,
        }
        entry = {"role": role, "description": description,
                 "logical_offset": pad, "logical_bytes": len(logical),
                 "complete_hex": complete.hex()}
        if is_trace:
            result["trace"] = entry
        else:
            result["roots"].append(entry)
    return result


def fixture_addresses(memory):
    addresses = {item["role"]: item["description"]["body_address"] + item["logical_offset"]
                 for item in memory["roots"]}
    trace = memory["trace"]
    trace_address = (None if trace is None else
                     trace["description"]["body_address"] + trace["logical_offset"])
    return addresses, trace_address


def fixture_arguments(side, case, memory, *, called=True):
    if not called:
        return None
    if memory["raw"]:
        return [0, case["lengths"][0], 0, case["lengths"][1]] + (
            [] if case["operation"] == "init" else [case["cycle"]])
    roots, trace = fixture_addresses(memory)
    pointers = [roots[view["root"]] + view["offset"] for view in case["views"]]
    if side == "hia":
        words = [pointers[0], case["views"][0]["length"],
                 pointers[1], case["views"][1]["length"]]
        return words + ([] if case["operation"] == "init" else [case["cycle"]])
    return ([pointers[0], pointers[1], trace] if case["operation"] == "init"
            else [pointers[0], case["cycle"], trace])


def fixture_row(spec, index=7, *, c_before=None, trace_before=None,
                protected=False, allocation_index=None):
    case = spec["case"]
    allocation_index = index if allocation_index is None else allocation_index
    raw = "null_pointer" in case
    trace_before = ("d6" * 16 if trace_before is None else trace_before)
    if raw:
        h_before = h_after = []
        h_status, admitted, c_after, c_return = BAD, False, None, None
        c_before, trace_before, trace_after = None, None, None
    else:
        h = fixture_outcome(case, case["roots_hex"])
        c_before = list(case["roots_hex"] if c_before is None else c_before)
        c = fixture_outcome(case, c_before)
        h_before, h_after, h_status = case["roots_hex"], h["roots"], h["status"]
        admitted, c_after, c_return = c["admitted"], c["roots"], c["timestamp"]
        if case["operation"] != "init":
            # C's scalar-return ABI never receives this logical result owner.
            role = case["views"][1]["root"]
            c_after = list(c_after)
            c_after[role] = c_before[role]
        trace_after = pack(*c["trace_words"]).hex() if admitted else trace_before
        if spec["variant"] == "query-wide-success-status":
            h_status = 1 << 32
        elif spec["variant"] == "query-result-plus-u32-limit":
            view = case["views"][1]
            owners = [bytearray.fromhex(value) for value in h_after]
            _put(owners, view, 0, pack((h["timestamp"] + (1 << 32)) % MOD))
            h_after = [bytes(owner).hex() for owner in owners]
        elif spec["variant"] != "correct":
            raise ValueError("Synthetic fixture supports only its explicit two wrong variants")
    row = {"index": index, "spec": copy.deepcopy(spec),
           "c_before_roots_hex": copy.deepcopy(c_before), "c_trace_before_hex": trace_before,
           "hia": None, "original_c": None}
    hia_memory = [
        fixture_memory(case, roots, allocation_index, protected=protected,
                       offsets=spec["alignment_offsets"])
        for roots in (h_before, h_after)
    ]
    row["hia"] = {
        "called": True, "entry": HIA_NAMES[case["operation"]],
        "signature": fixture_signature("hia", case["operation"]),
        "argv": fixture_arguments("hia", case, hia_memory[0]),
        "before": hia_memory[0], "after": hia_memory[1], "value": h_status,
        "library_before": copy.deepcopy(LIBRARIES[spec["variant"]]),
        "library_after": copy.deepcopy(LIBRARIES[spec["variant"]]),
    }
    if not raw:
        c_memory = [
            fixture_memory(case, roots, allocation_index, c_reference=True,
                           protected=protected, offsets=spec["alignment_offsets"], trace_hex=trace)
            for roots, trace in ((c_before, trace_before), (c_after, trace_after))
        ]
        row["original_c"] = {
            "called": admitted, "entry": C_NAMES[case["operation"]],
            "signature": fixture_signature("original_c", case["operation"]),
            "argv": fixture_arguments("original_c", case, c_memory[0], called=admitted),
            "before": c_memory[0], "after": c_memory[1],
            "value": c_return if admitted else None,
            "library_before": copy.deepcopy(LIBRARIES["original_c"]),
            "library_after": copy.deepcopy(LIBRARIES["original_c"]),
        }
    return row


def logical_roots(memory):
    result = []
    for entry in memory["roots"]:
        start = entry["description"]["offset"] + entry["logical_offset"]
        result.append(bytes.fromhex(entry["complete_hex"])[start:start + entry["logical_bytes"]].hex())
    return result


def logical_trace(memory):
    entry = memory["trace"]
    if entry is None:
        return None
    start = entry["description"]["offset"] + entry["logical_offset"]
    return bytes.fromhex(entry["complete_hex"])[start:start + 16].hex()


def flip_complete(entry, offset):
    raw = bytearray.fromhex(entry["complete_hex"])
    raw[offset] ^= 1
    entry["complete_hex"] = bytes(raw).hex()


def replace_trace(memory, *words):
    entry = memory["trace"]
    raw = bytearray.fromhex(entry["complete_hex"])
    start = entry["description"]["offset"] + entry["logical_offset"]
    raw[start:start + 16] = pack(*words)
    entry["complete_hex"] = bytes(raw).hex()


def relocate(entry, new_base):
    delta = new_base - entry["description"]["base"]
    entry["description"]["base"] = new_base
    entry["description"]["body_address"] += delta


def refresh_arguments(row, side):
    observation = row[side]
    observation["argv"] = fixture_arguments(side, row["spec"]["case"], observation["before"],
                                            called=observation["called"])


def retained_fixture():
    group = "synthetic-retained-two-actual-sides"
    h_roots = [(b"\x31" * 3 + request(255, 3, 2, 250, MASK - 4) + b"\xD0" * 13).hex(),
               (b"\x32" * 5 + b"\xA5" * 64 + b"\xD1" * 17).hex(),
               (b"\x33" * 7 + b"\xB6" * 8 + b"\xD2" * 19).hex()]
    c_roots = list(h_roots)
    trace = "d6" * 16
    plans = [
        ("init", 0, []),
        ("read", 254, []),
        ("read", 255, []),
        ("read", 0, [{"root": 1, "offset": 5, "bytes_hex": pack(0).hex()}]),
        ("cyc2time", 255, []),
        ("read", 0, [{"root": 1, "offset": 5, "bytes_hex": pack(1).hex()},
                     {"root": 2, "offset": 7, "bytes_hex": "cc" * 8}]),
        ("init", 0, [{"root": 0, "offset": 3,
                      "bytes_hex": request(MASK, U32, 63, MASK - 2, MASK - 100).hex()}]),
        ("read", MASK, []),
        ("cyc2time", MASK - 1, []),
    ]
    rows = []
    for step, (operation, cycle, updates) in enumerate(plans):
        h_roots = fixture_updates(h_roots, updates)
        c_roots = fixture_updates(c_roots, updates)
        views = ([{"root": 0, "offset": 3, "length": 40},
                  {"root": 1, "offset": 5, "length": 64}] if operation == "init" else
                 [{"root": 1, "offset": 5, "length": 64},
                  {"root": 2, "offset": 7, "length": 8}])
        case = {"id": group + "-" + str(step), "label": group + "-" + str(step),
                "operation": operation, "entry": HIA_NAMES[operation],
                "roots_hex": list(h_roots), "views": views, "cycle": cycle,
                "retained_group": group, "step": step, "caller_updates": copy.deepcopy(updates)}
        spec = specification(case, group="persistent", offsets=[3, 5, 7])
        row = fixture_row(spec, 100 + step, c_before=c_roots, trace_before=trace,
                          allocation_index=42)
        rows.append(row)
        h_roots = logical_roots(row["hia"]["after"])
        c_roots = logical_roots(row["original_c"]["after"])
        trace = logical_trace(row["original_c"]["after"])
    return rows


class TimecounterNativeContractTests(unittest.TestCase):
    """All calls are pure adapter checks over explicitly synthetic records."""

    def setUp(self):
        # A pure saved-record check must not silently start a real transport.
        forbidden = ((adapter, "Buffers"), (C, "CDLL"), (C, "PyDLL"),
                     (C, "string_at"), (C, "memmove"), (C, "memset"),
                     (subprocess, "Popen"))
        for owner, name in forbidden:
            patcher = mock.patch.object(owner, name, side_effect=AssertionError(
                "Synthetic contracts must not execute or allocate native subjects: " + name))
            patcher.start()
            self.addCleanup(patcher.stop)

    def verify(self, row, *, context=None, protected=False, allocation_index=None):
        context = row if context is None else context
        if allocation_index is None:
            allocation_index = context["hia"]["before"]["allocation_index"]
        return adapter.verify_row(
            row, context["spec"], context["index"], LIBRARIES,
            context["c_before_roots_hex"], context["c_trace_before_hex"],
            protected=protected, allocation_index=allocation_index)

    def reject(self, original, bad, *, protected=False):
        with self.assertRaises(ValueError):
            self.verify(bad, context=original, protected=protected)

    def test_signatures_preserve_three_physical_abis_and_void(self):
        for operation in OPS:
            with self.subTest(operation=operation):
                self.assertEqual(adapter.signature("hia", operation),
                                 fixture_signature("hia", operation))
                self.assertEqual(adapter.signature("original_c", operation),
                                 fixture_signature("original_c", operation))
                self.assertEqual(len(adapter.signature("hia", operation)["parameters"]),
                                 4 if operation == "init" else 5)
                self.assertEqual(len(adapter.signature("original_c", operation)["parameters"]), 3)
        for side, operation in (("c", "read"), ("hia", "unknown"), ("original_c", "unknown")):
            with self.assertRaises(ValueError):
                adapter.signature(side, operation)

    def test_ctypes_signatures_and_fake_function_contract(self):
        for side in ("hia", "original_c"):
            for operation in OPS:
                if side == "hia":
                    expected = [C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64]
                    if operation != "init":
                        expected.append(C.c_uint64)
                    restype = C.c_uint64
                else:
                    expected = ([C.c_void_p, C.c_void_p, C.c_void_p] if operation == "init"
                                else [C.c_void_p, C.c_ulonglong, C.c_void_p])
                    restype = None if operation == "init" else C.c_ulonglong
                with self.subTest(side=side, operation=operation):
                    self.assertEqual(adapter.ctypes_signature(side, operation), (expected, restype))
                    function = SimpleNamespace(argtypes=list(expected), restype=restype)
                    adapter.verify_function(function, side, operation)
                    function.restype = C.c_uint32
                    with self.assertRaises(ValueError):
                        adapter.verify_function(function, side, operation)
                    function = SimpleNamespace(argtypes=expected[:-1], restype=restype)
                    with self.assertRaises(ValueError):
                        adapter.verify_function(function, side, operation)

    def test_export_maps_keep_logical_hia_parameters_and_real_c_types(self):
        self.assertEqual(adapter.hia_exports(), {
            HIA_NAMES["init"]: {"parameters": [6, 7]},
            HIA_NAMES["read"]: {"parameters": [7, 7, 1]},
            HIA_NAMES["cyc2time"]: {"parameters": [6, 7, 1]},
        })
        expected = {
            C_NAMES["init"]: ([C.c_void_p, C.c_void_p, C.c_void_p], None),
            C_NAMES["read"]: ([C.c_void_p, C.c_ulonglong, C.c_void_p], C.c_ulonglong),
            C_NAMES["cyc2time"]: ([C.c_void_p, C.c_ulonglong, C.c_void_p], C.c_ulonglong),
        }
        self.assertEqual(adapter.c_exports(), expected)

    def test_typed_returns_reject_bool_float_narrowing_and_fake_void(self):
        for side in ("hia", "original_c"):
            for operation in OPS:
                if side == "original_c" and operation == "init":
                    self.assertIsNone(adapter.typed_return(side, operation, None))
                    invalid = (0, 1, False, 0.0, "", C.c_uint64(0))
                else:
                    for value in (0, 1, 1 << 32, 1 << 63, BAD, MASK):
                        self.assertIs(adapter.typed_return(side, operation, value), value)
                    invalid = (None, False, True, 0.0, 1.0, -1, MOD, "0", C.c_uint64(0))
                for value in invalid:
                    with self.subTest(side=side, operation=operation, value=repr(value)):
                        with self.assertRaises(ValueError):
                            adapter.typed_return(side, operation, value)

    def test_argument_words_derive_views_from_root_address_dictionary(self):
        case = two_owner_case("read", cycle=MASK)
        addresses = {0: 0x100000, 1: 0x200000}
        self.assertEqual(adapter.argument_words("hia", case, addresses),
                         [0x100003, 64, 0x200005, 8, MASK])
        c_addresses = {0: 0x100005, 1: 0x200003}
        self.assertEqual(adapter.argument_words("original_c", case, c_addresses,
                                               trace_address=0x300000),
                         [0x100008, MASK, 0x300000])
        self.assertNotIn(0x200008, adapter.argument_words(
            "original_c", case, c_addresses, trace_address=0x300000))
        for operation in ("init", "cyc2time"):
            case = two_owner_case(operation, cycle=MASK)
            expected_hia = [0x100003, 40 if operation == "init" else 64,
                            0x200005, 64 if operation == "init" else 8]
            if operation != "init":
                expected_hia.append(MASK)
            self.assertEqual(adapter.argument_words("hia", case, addresses), expected_hia)
        self.assertIsNone(adapter.argument_words(
            "original_c", case, object(), trace_address=None, called=False))

    def test_raw_argument_transport_is_null_length_only_and_c_is_forbidden(self):
        for operation in OPS:
            case = {"id": "synthetic-null-" + operation, "label": "synthetic-null-" + operation,
                    "operation": operation, "entry": HIA_NAMES[operation],
                    "lengths": [MAX_VIEW + 1, MASK], "cycle": MASK,
                    "null_pointer": True, "no_access": True}
            expected = [0, MAX_VIEW + 1, 0, MASK] + ([] if operation == "init" else [MASK])
            self.assertEqual(adapter.argument_words("hia", case, {}, raw=True), expected)
            with self.assertRaises(ValueError):
                adapter.argument_words("original_c", case, {}, raw=True)
            spec = specification(case, group="raw-pointer")
            row = fixture_row(spec)
            self.verify(row, protected=True)
            self.assertIsNone(row["original_c"])
            self.assertIsNone(row["c_before_roots_hex"])
            self.assertIsNone(row["c_trace_before_hex"])
            self.assertEqual(row["hia"]["before"]["roots"], [])
            self.assertIsNone(row["hia"]["before"]["trace"])
        valid_null = {"id": "synthetic-forbidden-valid-null", "label": "synthetic-forbidden-valid-null",
                      "operation": "read", "entry": HIA_NAMES["read"], "lengths": [64, 8],
                      "cycle": 0, "null_pointer": True, "no_access": True}
        forbidden = fixture_row(specification(valid_null, group="raw-pointer"))
        with self.assertRaises(ValueError):
            self.verify(forbidden, protected=True)

    def test_plan_has_exact_schema_and_retained_root_alignment_phases(self):
        source = (ROOT / "src/linux_timecounter_v1.hepta").read_text()
        normal = list(adapter.plan(source))
        protected = list(adapter.plan(source, protected=True))
        expected_keys = {"group", "variant", "case", "alignment_offsets"}
        self.assertTrue(normal)
        self.assertTrue(protected)
        for item in normal + protected:
            self.assertEqual(set(item), expected_keys)
            self.assertIs(type(item["alignment_offsets"]), list)
        self.assertEqual({item["group"] for item in normal},
                         {"ordinary", "persistent", "incorrect"})
        self.assertEqual({item["group"] for item in protected}, {"protected", "raw-pointer"})
        retained = [item for item in normal if item["group"] == "persistent"]
        self.assertEqual(len(retained), 20)
        self.assertTrue(all(item["alignment_offsets"] == [3, 5, 7] for item in retained))
        self.assertTrue(all(item["variant"] == "correct" for item in retained))
        wrong = [item for item in normal if item["group"] == "incorrect"]
        self.assertEqual(len(wrong), 14)
        self.assertEqual(len({item["variant"] for item in wrong}), 14)
        self.assertTrue(all(item["alignment_offsets"] == []
                            for item in protected if item["group"] == "raw-pointer"))

    def test_updated_roots_apply_only_explicit_caller_assignments(self):
        original = ["0102030405", "aabbccdd"]
        updates = [{"root": 0, "offset": 2, "bytes_hex": "fefe"},
                   {"root": 1, "offset": 3, "bytes_hex": "11"}]
        expected = ["0102fefe05", "aabbcc11"]
        self.assertEqual(adapter.updated_roots(original, updates), expected)
        self.assertEqual(original, ["0102030405", "aabbccdd"])
        self.assertEqual(updates[0]["bytes_hex"], "fefe")
        for update in ({"root": 2, "offset": 0, "bytes_hex": "00"},
                       {"root": 0, "offset": -1, "bytes_hex": "00"},
                       {"root": 0, "offset": 5, "bytes_hex": "00"},
                       {"root": False, "offset": 0, "bytes_hex": "00"},
                       {"root": 0, "offset": 0.0, "bytes_hex": "00"}):
            with self.subTest(update=update):
                with self.assertRaises(ValueError):
                    adapter.updated_roots(original, [update])

    def test_valid_synthetic_init_read_query_saved_rows(self):
        for operation in OPS:
            with self.subTest(operation=operation):
                row = fixture_row(specification(two_owner_case(operation, cycle=4)))
                result = self.verify(row)
                self.assertEqual(set(result), {"correct", "wanted", "c_expected"})
                if operation == "init":
                    self.assertIsNone(row["original_c"]["value"])
                else:
                    self.assertEqual(row["original_c"]["value"], 101)
                    first = row["spec"]["case"]["views"][1]["root"]
                    self.assertEqual(logical_roots(row["original_c"]["after"])[first],
                                     row["c_before_roots_hex"][first])

    def test_full_width_timestamps_are_independent_of_status(self):
        for operation in ("read", "cyc2time"):
            for value in (0, BAD, MASK, 1 << 63):
                with self.subTest(operation=operation, value=value):
                    case = two_owner_case(operation, state(MASK, 1, 0, 7, value), cycle=7)
                    row = fixture_row(specification(case))
                    self.verify(row)
                    self.assertEqual(row["hia"]["value"], 0)
                    self.assertEqual(row["original_c"]["value"], value)
                    view = case["views"][1]
                    data = bytes.fromhex(logical_roots(row["hia"]["after"])[view["root"]])
                    self.assertEqual(unpack(data[view["offset"]:view["offset"] + 8]), [value])
                    if value > U32:
                        bad = copy.deepcopy(row)
                        bad["original_c"]["value"] &= U32
                        self.reject(row, bad)

    def test_backward_unsigned_underflow_and_exact_half_boundary(self):
        plans = ((127, 126, 13835058055282163813),
                 (0, 127, 132), (0, 128, 69))
        for last, cycle, expected in plans:
            case = two_owner_case("cyc2time", state(255, 1, 2, last, 100, 3), cycle=cycle)
            row = fixture_row(specification(case))
            self.assertEqual(row["original_c"]["value"], expected)
            self.verify(row)
            first = case["views"][0]["root"]
            self.assertEqual(logical_roots(row["hia"]["after"])[first], case["roots_hex"][first])

    def test_callback_count_and_sample_are_observed_full_trace_words(self):
        for operation in OPS:
            row = fixture_row(specification(two_owner_case(operation, cycle=4)))
            self.verify(row)
            expected = [1, 0] if operation == "init" else ([1, 4] if operation == "read" else [0, 0])
            self.assertEqual(unpack(bytes.fromhex(logical_trace(row["original_c"]["after"]))), expected)
            for wrong in ((expected[0] + 1, expected[1]),
                          (expected[0], (expected[1] + (1 << 32)) % MOD)):
                bad = copy.deepcopy(row)
                replace_trace(bad["original_c"]["after"], *wrong)
                self.reject(row, bad)
        row = fixture_row(specification(two_owner_case("init")))
        bad = copy.deepcopy(row)
        bad["original_c"]["value"] = 0
        self.reject(row, bad)

    def test_refusal_keeps_every_owner_and_previous_trace_without_c_call(self):
        cases = (
            two_owner_case("init", request(shift=64)),
            two_owner_case("read", replace_word(state(), 0, 0), cycle=9),
            two_owner_case("cyc2time", replace_word(state(), 7, 4), cycle=9),
            two_owner_case("read", lengths=(63, 8), cycle=9),
        )
        previous_trace = pack(9, MASK).hex()
        for case in cases:
            row = fixture_row(specification(case), trace_before=previous_trace)
            self.verify(row)
            self.assertEqual(row["hia"]["value"], BAD)
            self.assertFalse(row["original_c"]["called"])
            self.assertIsNone(row["original_c"]["argv"])
            self.assertIsNone(row["original_c"]["value"])
            for side in ("hia", "original_c"):
                self.assertEqual(row[side]["before"], row[side]["after"])
            self.assertEqual(logical_trace(row["original_c"]["after"]), previous_trace)
            bad = copy.deepcopy(row)
            first = bad["hia"]["after"]["roots"][0]
            flip_complete(first, first["description"]["offset"] + first["logical_offset"])
            self.reject(row, bad)
            bad = copy.deepcopy(row)
            replace_trace(bad["original_c"]["after"], 0, 0)
            self.reject(row, bad)
            bad = copy.deepcopy(row)
            bad["original_c"]["called"] = True
            self.reject(row, bad)

    def test_skip_c_never_records_argv_or_a_fabricated_return(self):
        row = fixture_row(specification(two_owner_case("read", replace_word(state(), 0, 0))))
        for key, value in (("argv", [1, 2, 3]), ("value", 0), ("called", 0)):
            bad = copy.deepcopy(row)
            bad["original_c"][key] = value
            self.reject(row, bad)

    def test_saved_values_and_record_numbers_reject_bool_float_and_overflow(self):
        row = fixture_row(specification(two_owner_case("read", cycle=4)))
        for side, key, values in (
                ("hia", "value", (False, 0.0, -1, MOD)),
                ("original_c", "value", (True, 101.0, -1, MOD)),
                ("hia", "called", (1, 1.0))):
            for value in values:
                bad = copy.deepcopy(row)
                bad[side][key] = value
                self.reject(row, bad)
        for value in (True, float(row["index"])):
            bad = copy.deepcopy(row)
            bad["index"] = value
            self.reject(row, bad)
        for value in (False, float(row["hia"]["before"]["allocation_index"])):
            bad = copy.deepcopy(row)
            bad["hia"]["before"]["allocation_index"] = value
            self.reject(row, bad)

    def test_saved_schema_rejects_missing_and_additional_fields(self):
        row = fixture_row(specification(two_owner_case("read", cycle=4)))
        paths = ((), ("hia",), ("original_c",), ("hia", "signature"),
                 ("hia", "before"), ("hia", "before", "roots", 0),
                 ("hia", "before", "roots", 0, "description"))
        for path in paths:
            for extra in (False, True):
                bad = copy.deepcopy(row)
                target = bad
                for part in path:
                    target = target[part]
                if extra:
                    target["unexpected_synthetic_field"] = None
                else:
                    del target[next(iter(target))]
                with self.subTest(path=path, extra=extra):
                    self.reject(row, bad)

    def test_saved_argv_binds_root_views_order_length_and_full_cycle(self):
        row = fixture_row(specification(two_owner_case("read", cycle=MASK)))
        corruptions = (
            ("hia", 0, row["hia"]["argv"][2]),
            ("hia", 1, row["hia"]["argv"][1] - 1),
            ("hia", 4, U32),
            ("hia", 1, float(row["hia"]["argv"][1])),
            ("original_c", 0, row["original_c"]["argv"][0] + 8),
            ("original_c", 1, U32),
            ("original_c", 2, row["hia"]["argv"][2]),
        )
        for side, index, value in corruptions:
            bad = copy.deepcopy(row)
            bad[side]["argv"][index] = value
            self.reject(row, bad)
        bad = copy.deepcopy(row)
        bad["original_c"]["argv"].append(row["hia"]["argv"][2])
        self.reject(row, bad)

    def test_library_bindings_are_immutable_and_side_specific(self):
        row = fixture_row(specification(two_owner_case("read")))
        for side in ("hia", "original_c"):
            for phase in ("library_before", "library_after"):
                bad = copy.deepcopy(row)
                bad[side][phase]["file_sha256"] = "f" * 64
                self.reject(row, bad)
        bad = copy.deepcopy(row)
        bad["original_c"]["library_after"] = copy.deepcopy(LIBRARIES["correct"])
        self.reject(row, bad)

    def test_verify_memory_returns_root_bases_trace_and_complete_spans(self):
        row = fixture_row(specification(two_owner_case("read", cycle=MASK)))
        for side in ("hia", "original_c"):
            memory = row[side]["before"]
            roots = (row["spec"]["case"]["roots_hex"] if side == "hia"
                     else row["c_before_roots_hex"])
            pointers, trace, spans = adapter.verify_memory(
                memory, row["spec"]["case"], roots, memory["allocation_index"],
                protected=False, c_reference=side == "original_c", raw=False,
                alignment_offsets=row["spec"]["alignment_offsets"],
                trace_hex=None if side == "hia" else row["c_trace_before_hex"])
            expected_pointers, expected_trace = fixture_addresses(memory)
            self.assertEqual(pointers, expected_pointers)
            self.assertEqual(trace, expected_trace)
            entries = memory["roots"] + ([] if memory["trace"] is None else [memory["trace"]])
            self.assertEqual([tuple(span) for span in spans],
                             [(entry["description"]["base"],
                               entry["description"]["base"] + entry["description"]["bytes"])
                              for entry in entries])
            if side == "original_c":
                self.assertEqual(trace % 8, 0)
                for view in row["spec"]["case"]["views"]:
                    self.assertEqual((pointers[view["root"]] + view["offset"]) % 8, 0)

    def test_complete_guards_and_all_c_padding_are_independently_checked(self):
        row = fixture_row(specification(two_owner_case("read", cycle=4)))
        for side in ("hia", "original_c"):
            for phase in ("before", "after"):
                for role in range(2):
                    for location in ("prefix", "suffix"):
                        bad = copy.deepcopy(row)
                        entry = bad[side][phase]["roots"][role]
                        flip_complete(entry, 0 if location == "prefix"
                                      else len(bytes.fromhex(entry["complete_hex"])) - 1)
                        self.reject(row, bad)
        padding_positions = 0
        for target in ("root", "trace"):
            memory = row["original_c"]["before"]
            entry = memory["roots"][0] if target == "root" else memory["trace"]
            start = entry["description"]["offset"]
            pad = entry["logical_offset"]
            end = start + entry["description"]["length"]
            logical_end = start + pad + entry["logical_bytes"]
            positions = list(range(start, start + pad)) + list(range(logical_end, end))
            self.assertEqual(len(positions), 7)
            for position in positions:
                bad = copy.deepcopy(row)
                victim = (bad["original_c"]["before"]["roots"][0] if target == "root"
                          else bad["original_c"]["before"]["trace"])
                flip_complete(victim, position)
                self.reject(row, bad)
                padding_positions += 1
        self.assertEqual(padding_positions, 14)

    def test_geometry_uses_exact_allocation_index_and_strict_integer_fields(self):
        row = fixture_row(specification(two_owner_case("read")), index=17, allocation_index=4)
        self.verify(row)
        with self.assertRaises(ValueError):
            self.verify(row, allocation_index=17)
        for key in ("base", "body_address", "offset", "length", "bytes"):
            bad = copy.deepcopy(row)
            descriptor = bad["hia"]["before"]["roots"][0]["description"]
            descriptor[key] = float(descriptor[key])
            self.reject(row, bad)
        for key in ("role", "logical_offset", "logical_bytes"):
            bad = copy.deepcopy(row)
            entry = bad["hia"]["before"]["roots"][0]
            entry[key] = float(entry[key])
            self.reject(row, bad)
        bad = copy.deepcopy(row)
        bad["original_c"]["before"]["trace"]["logical_bytes"] = True
        self.reject(row, bad)
        bad = copy.deepcopy(row)
        bad["hia"]["after"]["roots"][1]["role"] = 0
        self.reject(row, bad)
        bad = copy.deepcopy(row)
        bad["original_c"]["before"]["roots"][0]["logical_offset"] += 1
        self.reject(row, bad)

    def test_all_root_trace_and_cross_side_spans_must_be_disjoint(self):
        row = fixture_row(specification(two_owner_case("read")))
        # Preserve internally consistent base/body addresses and argv so an
        # overlap cannot be rejected merely as a stale-pointer typo.
        bad = copy.deepcopy(row)
        new_base = bad["original_c"]["before"]["roots"][0]["description"]["base"]
        for phase in ("before", "after"):
            relocate(bad["original_c"][phase]["roots"][1], new_base)
        refresh_arguments(bad, "original_c")
        self.reject(row, bad)
        bad = copy.deepcopy(row)
        new_base = bad["original_c"]["before"]["roots"][0]["description"]["base"]
        for phase in ("before", "after"):
            relocate(bad["original_c"][phase]["trace"], new_base)
        refresh_arguments(bad, "original_c")
        self.reject(row, bad)
        bad = copy.deepcopy(row)
        new_base = bad["original_c"]["before"]["roots"][0]["description"]["base"]
        for phase in ("before", "after"):
            relocate(bad["hia"][phase]["roots"][0], new_base)
        refresh_arguments(bad, "hia")
        self.reject(row, bad)

    def test_protected_fixtures_bind_readonly_state_and_both_guard_pages(self):
        for operation in OPS:
            case = two_owner_case(operation, cycle=4)
            spec = specification(case, group="protected")
            row = fixture_row(spec, protected=True)
            self.verify(row, protected=True)
            for side in ("hia", "original_c"):
                memory = row[side]["before"]
                roots = case["roots_hex"] if side == "hia" else row["c_before_roots_hex"]
                _, _, spans = adapter.verify_memory(
                    memory, case, roots, memory["allocation_index"],
                    protected=True, c_reference=side == "original_c", raw=False,
                    alignment_offsets=spec["alignment_offsets"],
                    trace_hex=None if side == "hia" else row["c_trace_before_hex"])
                entries = memory["roots"] + ([] if memory["trace"] is None else [memory["trace"]])
                self.assertEqual([tuple(span) for span in spans],
                                 [(entry["description"]["base"] - PAGE,
                                   entry["description"]["base"] + entry["description"]["bytes"] + PAGE)
                                  for entry in entries])
            for side, role in (("hia", 0), ("original_c", 0), ("original_c", 1)):
                bad = copy.deepcopy(row)
                descriptor = bad[side]["before"]["roots"][role]["description"]
                descriptor["readonly_mapping"] = not descriptor["readonly_mapping"]
                self.reject(row, bad, protected=True)
            bad = copy.deepcopy(row)
            bad["original_c"]["before"]["trace"]["description"]["readonly_mapping"] = True
            self.reject(row, bad, protected=True)

    def test_protected_payload_disjointness_does_not_hide_shared_guard_pages(self):
        row = fixture_row(specification(two_owner_case("read"), group="protected"), protected=True)
        bad = copy.deepcopy(row)
        first = bad["original_c"]["before"]["roots"][0]["description"]
        # Accessible pages are separated by one page; their full mappings still
        # overlap on that guard page and must be rejected.
        new_base = first["base"] + first["bytes"] + PAGE
        for phase in ("before", "after"):
            relocate(bad["original_c"][phase]["roots"][1], new_base)
        refresh_arguments(bad, "original_c")
        self.reject(row, bad, protected=True)

    def test_wrong_variant_records_keep_wide_hia_status_and_value(self):
        for variant in WIDE_VARIANTS:
            spec = specification(two_owner_case("cyc2time", cycle=0),
                                 group="incorrect", variant=variant)
            row = fixture_row(spec)
            self.verify(row)
            self.assertEqual(row["original_c"]["value"], 100)
            bad = copy.deepcopy(row)
            if variant == "query-wide-success-status":
                self.assertEqual(row["hia"]["value"], 1 << 32)
                bad["hia"]["value"] &= U32
            else:
                case = row["spec"]["case"]
                view = case["views"][1]
                entry = bad["hia"]["after"]["roots"][view["root"]]
                complete = bytearray.fromhex(entry["complete_hex"])
                start = entry["description"]["offset"] + entry["logical_offset"] + view["offset"]
                self.assertEqual(unpack(complete[start:start + 8]), [100 + (1 << 32)])
                complete[start:start + 8] = pack(100)
                entry["complete_hex"] = bytes(complete).hex()
            self.reject(row, bad)

    def test_retained_history_keeps_two_actual_sides_and_trace_without_reallocation(self):
        rows = retained_fixture()
        self.assertEqual(len(rows), 9)
        saw_result_divergence = False
        saw_refusal = False
        for index, row in enumerate(rows):
            self.verify(row)
            self.assertEqual(row["hia"]["before"]["allocation_index"], 42)
            self.assertEqual(row["original_c"]["before"]["allocation_index"], 42)
            if index:
                adapter.verify_retained_transition(rows[index - 1], row)
            h_after = logical_roots(row["hia"]["after"])
            c_after = logical_roots(row["original_c"]["after"])
            self.assertEqual(h_after[1], c_after[1])
            saw_result_divergence |= h_after[2] != c_after[2]
            if not row["original_c"]["called"]:
                saw_refusal = True
                self.assertEqual(row["original_c"]["before"], row["original_c"]["after"])
        self.assertTrue(saw_result_divergence)
        self.assertTrue(saw_refusal)

    def test_retained_transition_rejects_group_step_and_allocation_movement(self):
        previous, row = retained_fixture()[1:3]
        for field, value in (("retained_group", "different-session"), ("step", 9)):
            bad = copy.deepcopy(row)
            bad["spec"]["case"][field] = value
            with self.assertRaises(ValueError):
                adapter.verify_retained_transition(previous, bad)
        moved = fixture_row(row["spec"], row["index"],
                            c_before=row["c_before_roots_hex"],
                            trace_before=row["c_trace_before_hex"], allocation_index=43)
        self.verify(moved)
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(previous, moved)
        moved = copy.deepcopy(row)
        for phase in ("before", "after"):
            entry = moved["hia"][phase]["roots"][0]
            relocate(entry, entry["description"]["base"] + 0x800000)
        refresh_arguments(moved, "hia")
        self.verify(moved)
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(previous, moved)

    def test_retained_transition_rejects_trace_reset_even_when_current_row_is_valid(self):
        previous, row = retained_fixture()[1:3]
        self.assertNotEqual(row["c_trace_before_hex"], "d6" * 16)
        reset = fixture_row(row["spec"], row["index"],
                            c_before=row["c_before_roots_hex"], trace_before="d6" * 16,
                            allocation_index=42)
        self.verify(reset)
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(previous, reset)

    def test_retained_transition_rejects_hia_result_owner_substituted_for_c_history(self):
        previous, row = retained_fixture()[1:3]
        substitute = copy.deepcopy(row["c_before_roots_hex"])
        h_before = row["spec"]["case"]["roots_hex"]
        self.assertNotEqual(substitute[2], h_before[2])
        substitute[2] = h_before[2]
        overwritten = fixture_row(row["spec"], row["index"], c_before=substitute,
                                  trace_before=row["c_trace_before_hex"], allocation_index=42)
        # The C result owner is unused during this individual read. Only the
        # separate actual-history gate can distinguish the substituted owner.
        self.verify(overwritten)
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(previous, overwritten)

    def test_retained_transition_rejects_changed_caller_updates_and_trace_assignment(self):
        rows = retained_fixture()
        previous, row = rows[4:6]
        self.verify(previous)
        self.verify(row)
        adapter.verify_retained_transition(previous, row)
        for updates in (
                [{"root": 1, "offset": 5, "bytes_hex": pack(2).hex()}],
                [{"root": 3, "offset": 0, "bytes_hex": pack(0).hex()}],
                []):
            bad = copy.deepcopy(row)
            bad["spec"]["case"]["caller_updates"] = updates
            with self.assertRaises(ValueError):
                adapter.verify_retained_transition(previous, bad)

    def test_retained_transition_rejects_library_and_alignment_substitution(self):
        previous, row = retained_fixture()[1:3]
        bad = copy.deepcopy(row)
        bad["hia"]["library_before"]["text_sha256"] = "e" * 64
        bad["hia"]["library_after"]["text_sha256"] = "e" * 64
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(previous, bad)
        bad = copy.deepcopy(row)
        bad["spec"]["alignment_offsets"][0] += 8
        for side in ("hia", "original_c"):
            for phase in ("before", "after"):
                bad[side][phase]["alignment_offsets"][0] += 8
        with self.assertRaises(ValueError):
            adapter.verify_retained_transition(previous, bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
