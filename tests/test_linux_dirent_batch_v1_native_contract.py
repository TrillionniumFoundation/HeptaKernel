#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic contracts for legacy-dirent native transport and saved records.

These tests build ordinary Python byte strings and JSON-shaped observations.
They never allocate native owners, load a library, execute a model/HIA target,
compile, decode, call a host oracle, or observe actual guard pages. All such
boundaries are blocked by mocks while each test runs. A mock acceptance is
only a contract check; it is not a native observation or qualification.
"""
from __future__ import annotations

import copy
import ctypes as C
import hashlib
import mmap
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]

import linux_dirent_batch_v1_cases as catalog
import linux_dirent_batch_v1_native_cases as controls
import linux_dirent_batch_v1_native_adapter as adapter
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit

ENTRY = "native_linux_dirent_batch_v1"
U64 = 18446744073709551615
EINVAL = 18446744073709551594
ALLOCATION = 7
BASES = (0x1100100000, 0x2200200000, 0x3300300000)
ORDINARY_PREFIX = (69, 74, 79)
GUARDED_LAYOUT = {
    24: (4096, 4072), 31: (4096, 4065), 32: (4096, 4064),
    4120: (8192, 4072), 4128: (8192, 4064),
}
SIGNATURE = {
    "entry": ENTRY,
    "parameters": ["readonly-void-pointer", "unsigned-u64",
                   "mutable-void-pointer", "unsigned-u64",
                   "mutable-void-pointer", "unsigned-u64"],
    "result": "unsigned-u64",
}
# Deliberately synthetic binding: no file, ELF, memfd or live mapping exists.
BINDING = {"file_bytes": 12345, "file_sha256": "11" * 32,
           "text_bytes": 6789, "text_sha256": "22" * 32, "seals": 15}
REQUEST_BEFORE = "0100000000000000000000000000000044332211000000001800000000000000"
REQUEST_AFTER = "0100000000000000010000000000000009000000000000001800000000000000"
CORRECT24 = "0100000000000000090000000000000018006100a5a5a508"
NAME19_24 = "010000000000000009000000000000001800a56100a5a508"
TYPE18_24 = "0100000000000000090000000000000018006100a5a5a5a5"

PINS = {
    "compatibility/native-linux-dirent-batch-v1-abi.json": {
        "bytes": 6336,
        "sha256": "18854a3bb2ed14de4df1dd814bbe500fbf94a600a903c446f63601c37696195b",
        "git_blob": "8ef6970a23d6647375975b1a7b703beeb82c5cf5"
    },
    "compatibility/native-linux-dirent-batch-v1-linux-source-lock.json": {
        "bytes": 13834,
        "sha256": "74c854b03c26a373fe467cc8ed7623ef73b8481a98bd3328d00ff45db13abd10",
        "git_blob": "c338a7ad2ebddbb2149fa593e5c2bf2936386cab"
    },
    "src/linux_dirent_batch_v1.hepta": {
        "bytes": 15466,
        "sha256": "67d281f7a23eff927330fae9ca05c0f4b77852daca5870258ba66e75ae0ef731",
        "git_blob": "69c1b10148a538135c0caf4e2d0c80e302393250"
    },
    "tests/linux_dirent_batch_v1_cases.py": {
        "bytes": 19046,
        "sha256": "4b7338fc8e3ee79ef6f7038811f6020ad6cfd8bcd4fb77c26565a1346d30165d",
        "git_blob": "d74af3fb9de42d2ef74e6dd9acd1bf2c6ef8e8fd"
    },
    "tests/linux_dirent_batch_v1_native_cases.py": {
        "bytes": 19450,
        "sha256": "98e7b4ab283c21f5f1bd3b50a311c1e43b2d34ee6d2931265ddb98b28e841fb8",
        "git_blob": "53e42231e7acb1213a2bcb71b1744da909660a1f"
    },
    "tests/linux_dirent_batch_v1_native_adapter.py": {
        "bytes": 21540,
        "sha256": "834c9bbda6d9a870bb3dbcf79bbc78173d73a7d12c1b4987c30346bffe9a28b3",
        "git_blob": "d799081578e84cd99e5fedbcc19bacda62428b3d"
    },
    "tests/linux_ucs2_v1_native_support.py": {
        "bytes": 16440,
        "sha256": "bd02b751f6378379246545e6675d5fa88f8d8dcb341ec72fd8a8c9f02704f2c3",
        "git_blob": "2317864d4259a6be891d3419fb08eab4f4b13bb9"
    },
    "tests/linux_ucs2_v1_replay_audit.py": {
        "bytes": 9850,
        "sha256": "e9fa76d264d670dc12acb219aa12f16d45e6ffa86beab62a2cecfb64160eac3c",
        "git_blob": "8c5b1c04c1679a38fd03d6f4d76244cd7543abf7"
    },
    "tests/hia_primitives_native.py": {
        "bytes": 27971,
        "sha256": "f5b695232421855524ccd2d09fa9f31c1352621bc898ca08f5759a1f04b3a833",
        "git_blob": "b6f95e43358c89c99a0b7d70e7382d43f28d0dad"
    }
}

def _forbidden(*args, **kwargs):
    raise AssertionError("native/model/compiler/decoder/process boundary is forbidden in this synthetic contract")


def _word(value):
    return int(value).to_bytes(8, "little")


def _request(count, cursor, cookie, capacity):
    # Literal fixture assembly; these four values are supplied by each test.
    return b"".join(_word(value) for value in (count, cursor, cookie, capacity))


def _single():
    """Independent exact single-a fixture, including both levels of canaries."""
    snapshot = (
        b"\xc1" * 3 +
        bytes.fromhex("010000000000000009000000000000000100000008000000") +
        b"\xb4" * 8 + b"a" + b"\xd6" * 4095 + b"\xe9" * 9
    )
    before = [
        snapshot.hex(),
        (b"\xcc" * 5 + bytes.fromhex(REQUEST_BEFORE) + b"\xe2" * 11).hex(),
        (b"\xd7" * 7 + b"\xa5" * 32 + b"\xdb" * 13).hex(),
    ]
    after = [
        snapshot.hex(),
        (b"\xcc" * 5 + bytes.fromhex(REQUEST_AFTER) + b"\xe2" * 11).hex(),
        (b"\xd7" * 7 + bytes.fromhex(CORRECT24) + b"\xa5" * 8 + b"\xdb" * 13).hex(),
    ]
    return {
        "id": 3, "label": "single-a", "entry": ENTRY, "category": "ordinary",
        "lengths": [4128, 32, 32],
        "views": [{"root": 0, "offset": 3, "length": 4128},
                  {"root": 1, "offset": 5, "length": 32},
                  {"root": 2, "offset": 7, "length": 32}],
        "roots_hex": before, "expected_return_u64": 24,
        "expected_roots_after_hex": after,
        "expected_write_spans": [[2, 0, 18], [2, 18, 2], [2, 23, 1], [1, 8, 16]],
        "expected_no_payload_read_views": [2], "original_c": None,
    }


def _physical(case, roots, *, protected=False):
    """Fabricate a saved-memory record from explicit bytes, never an allocation."""
    descriptions, views = [], []
    for role, value in enumerate(roots):
        logical = bytes.fromhex(value)
        if protected:
            size, offset = GUARDED_LAYOUT[len(logical)]
            complete = bytes([0x91 + role]) * offset + logical
        else:
            offset = ORDINARY_PREFIX[role]
            complete = (bytes([0x91 + role]) * offset + logical +
                        bytes([0xB1 + role]) * 64)
            size = len(complete)
        description = {
            "base": BASES[role], "body_address": BASES[role] + offset,
            "offset": offset, "length": len(logical), "bytes": size,
            "protected": protected,
            "readonly_mapping": protected and role == 0,
            "exact_root_end_prot_none": protected,
        }
        descriptions.append({"role": role, "description": description,
                             "complete_hex": complete.hex()})
        view = copy.deepcopy(case["views"][role])
        view["address"] = description["body_address"] + view["offset"]
        views.append(view)
    return {"allocation_index": ALLOCATION, "protected": protected, "raw": False,
            "roots": descriptions, "views": views}


def _physical_arguments(memory):
    # Manual six-word JSON observation; no call to argument_words.
    words = []
    for view in memory["views"]:
        words.extend([view["address"], view["length"]])
    return words


def _permission_events(case, memory):
    """Explicit deny-then-reverse-restore event fixture, not mprotect calls."""
    roles = case.get("protection_contract", {}).get("views_with_inaccessible_payload", [])
    events = []
    for role in roles:
        desc = memory["roots"][role]["description"]
        events.append({"index": len(events), "phase": "deny", "root": role,
                       "address": desc["base"], "bytes": desc["bytes"],
                       "protection": 0, "return": 0})
    for role in reversed(roles):
        desc = memory["roots"][role]["description"]
        events.append({"index": len(events), "phase": "restore", "root": role,
                       "address": desc["base"], "bytes": desc["bytes"],
                       "protection": 1 if role == 0 else 3, "return": 0})
    return events


def _saved_row(spec, before, after, value, *, index=11, protected=False):
    first = _physical(spec["case"], before, protected=protected)
    last = _physical(spec["case"], after, protected=protected)
    return {
        "index": index, "spec": copy.deepcopy(spec),
        "hia": {"called": True, "entry": ENTRY, "signature": copy.deepcopy(SIGNATURE),
                "argv": _physical_arguments(first), "before": first, "after": last,
                "value": value, "library_before": copy.deepcopy(BINDING),
                "library_after": copy.deepcopy(BINDING)},
        "permission_events": _permission_events(spec["case"], first),
        "comparison": "independent-hand-vectors-and-model", "original_c": None,
    }


def _result(value, roots):
    return {"return_u64": value, "roots_after_hex": copy.deepcopy(roots), "original_c": None}


def _poke(memory, role, physical_offset, value):
    body = bytearray.fromhex(memory["roots"][role]["complete_hex"])
    body[physical_offset] = value
    memory["roots"][role]["complete_hex"] = body.hex()


def _retained_hand():
    """Five complete before/after states from three explicit record literals."""
    a = (bytes.fromhex("010000000000000009000000000000000100000008000000") +
         b"\xb4" * 8 + b"a" + b"\xd6" * 4095)
    b = (bytes.fromhex("020000000000000005000000000000000200000004000000") +
         b"\xb4" * 8 + b"bc" + b"\xd6" * 4094)
    five = (bytes.fromhex("0300000000000000ffffffffffffffff050000000a000000") +
            b"\xb4" * 8 + b"12345" + b"\xd6" * 4091)
    snapshot = (b"\xc1" * 3 + a + b + five + b"\xe9" * 9).hex()
    output1 = bytes.fromhex(CORRECT24) + b"\xa5" * 16
    output2 = bytes.fromhex("020000000000000005000000000000001800626300a5a504") + b"\xa5" * 16
    output3 = bytes.fromhex(
        "0300000000000000ffffffffffffffff2000313233343500a5a5a5a5a5a5a50a"
    ) + b"\xa5" * 8

    def roots(cursor, cookie, capacity, output):
        return [
            snapshot,
            (b"\xcc" * 5 + _request(3, cursor, cookie, capacity) + b"\xe2" * 11).hex(),
            (b"\xd7" * 7 + output + b"\xdb" * 13).hex(),
        ]

    initial = roots(0, 27, 24, b"\xa5" * 40)
    first = roots(1, 9, 24, output1)
    second = roots(2, 5, 24, output2)
    updated = roots(2, 5, 32, output2)
    third = roots(3, U64, 32, output3)
    return [
        (initial, first, 24, []),
        (first, second, 24, []),
        (second, second, EINVAL, []),
        (updated, third, 32, [{"root": 1, "offset": 29, "data_hex": "2000000000000000"}]),
        (third, third, 0, []),
    ]


class LegacyDirentNativeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "src/linux_dirent_batch_v1.hepta").read_text()
        cls.adapter_source = (ROOT / "tests/linux_dirent_batch_v1_native_adapter.py").read_text()

    def setUp(self):
        boundaries = [
            (adapter, "Buffers"), (transport, "Allocation"), (transport, "Buffers"),
            (transport, "SealedLibrary"), (transport, "GuardedView"),
            (transport, "local_imports"), (transport.ast, "parse"),
            (transport.ast, "walk"), (audit, "ReplayAudit"), (audit, "_elf_text"),
            (transport.native, "build"), (transport.native, "verify_build"),
            (transport.native, "inspect_object"), (transport.native, "inspect_oracle_library"),
            (transport.native, "elf"), (transport.native, "Loaded"),
            (transport.native, "compile_twice"), (transport.native, "gate_call"),
            (transport.native, "reconstruct_stack"), (transport.native.stack, "decode"),
            (transport.native.stack, "Analyzer"), (transport.native.prelink, "load_gate"),
            (C, "CDLL"), (C, "PyDLL"), (C, "CFUNCTYPE"), (C, "cast"),
            (C, "string_at"), (C, "memmove"), (C, "memset"), (C, "addressof"),
            (mmap, "mmap"), (subprocess, "Popen"), (subprocess, "run"),
            (subprocess, "call"), (subprocess, "check_call"), (subprocess, "check_output"),
            (os, "system"), (catalog, "model"),
        ]
        for name in ("fork", "posix_spawn", "posix_spawnp"):
            if hasattr(os, name):
                boundaries.append((os, name))
        self.blocked = []
        for owner, name in boundaries:
            patcher = mock.patch.object(owner, name, side_effect=_forbidden)
            boundary = patcher.start()
            self.addCleanup(patcher.stop)
            self.blocked.append(boundary)

    def tearDown(self):
        for boundary in self.blocked:
            boundary.assert_not_called()

    def assertRefused(self, function, *args, **kwargs):
        with self.assertRaises((ValueError, TypeError, KeyError)):
            function(*args, **kwargs)

    def check_row(self, row, spec, correct, wanted, *, protected=False, index=None):
        # A literal mock supplies expected values to the saved-record verifier.
        # No model, native target or owner allocation is used.
        with mock.patch.object(adapter, "outcomes",
                               return_value=(copy.deepcopy(correct), copy.deepcopy(wanted))) as expected:
            result = adapter.verify_row(row, spec, row["index"] if index is None else index, BINDING,
                                        protected=protected, allocation_index=ALLOCATION)
        expected.assert_called_once()
        return result


    def make_retained_rows(self):
        groups = catalog.persistent_cases()
        self.assertEqual(len(groups), 1)
        session = groups[0]
        hand = _retained_hand()
        self.assertEqual(len(session["steps"]), len(hand))
        self.assertEqual(session["initial_roots_hex"], hand[0][0])
        result = []
        for step, (case, values) in enumerate(zip(session["steps"], hand)):
            before, after, value, updates = values
            self.assertEqual(case["roots_hex"], before)
            self.assertEqual(case["expected_roots_after_hex"], after)
            self.assertEqual(case["expected_return_u64"], value)
            self.assertEqual(case["caller_updates"], updates)
            spec = {"group": "retained", "variant": "correct", "case": case,
                    "session": session["id"], "step": step, "steps": 5}
            row = _saved_row(spec, before, after, value, index=100 + step)
            result.append((spec, row, before, after, value, updates))
        return result


    def test_01_complete_source_pins(self):
        for path, identity in PINS.items():
            with self.subTest(path=path):
                raw = (ROOT / path).read_bytes()
                self.assertEqual(len(raw), identity["bytes"])
                self.assertEqual(hashlib.sha256(raw).hexdigest(), identity["sha256"])
                header = b"blob " + str(len(raw)).encode("ascii") + b"\0"
                self.assertEqual(hashlib.sha1(header + raw).hexdigest(), identity["git_blob"])

    def test_02_logical_and_physical_signatures(self):
        self.assertEqual(adapter.signature(), SIGNATURE)
        self.assertEqual(adapter.hia_exports(), {ENTRY: {"parameters": [6, 7, 7], "effects": 14}})
        arguments, result = adapter.ctypes_signature()
        self.assertEqual(arguments, [C.c_void_p, C.c_uint64, C.c_void_p,
                                     C.c_uint64, C.c_void_p, C.c_uint64])
        self.assertIs(result, C.c_uint64)
        changed = adapter.signature()
        changed["parameters"][0] = "changed"
        self.assertEqual(adapter.signature(), SIGNATURE)

    def test_03_six_words_preserve_high_addresses_and_view_offsets(self):
        case = _single()
        bases = {0: BASES[0] + 69, 1: BASES[1] + 74, 2: BASES[2] + 79}
        self.assertEqual(adapter.argument_words(case, bases),
                         [BASES[0] + 72, 4128, BASES[1] + 79, 32, BASES[2] + 86, 32])
        self.assertGreater(min(bases.values()), 0xFFFFFFFF)
        self.assertNotEqual(adapter.argument_words(case, bases)[0], (BASES[0] + 72) & 0xFFFFFFFF)

    def test_04_argument_metadata_refuses_raw_bad_roles_and_overflow(self):
        case = _single()
        addresses = dict(enumerate(BASES))
        for raw in (True, 0, None):
            with self.subTest(raw=raw):
                self.assertRefused(adapter.argument_words, case, addresses, raw=raw)
        for bad in ({0: BASES[0], 1: BASES[1]},
                    {0: BASES[0], True: BASES[1], 2: BASES[2]},
                    {0: 0, 1: BASES[1], 2: BASES[2]},
                    {0: U64, 1: BASES[1], 2: BASES[2]}):
            self.assertRefused(adapter.argument_words, case, bad)
        for role, key, value in ((0, "root", True), (1, "offset", 5.0),
                                 (2, "length", U64 + 1)):
            bad = copy.deepcopy(case)
            bad["views"][role][key] = value
            self.assertRefused(adapter.argument_words, bad, addresses)
        bad = copy.deepcopy(case)
        bad["lengths"][1] = 31
        self.assertRefused(adapter.argument_words, bad, addresses)

    def test_05_return_is_a_complete_exact_u64(self):
        for value in (0, 24, 4120, 4294967320, EINVAL, U64):
            self.assertIs(type(adapter.typed_return(value)), int)
            self.assertEqual(adapter.typed_return(value), value)
        for value in (False, True, 24.0, "24", None, -1, U64 + 1):
            with self.subTest(value=value):
                self.assertRefused(adapter.typed_return, value)

    def test_06_function_declaration_never_narrows_words(self):
        good = SimpleNamespace(argtypes=[C.c_void_p, C.c_uint64] * 3, restype=C.c_uint64)
        self.assertIsNone(adapter.verify_function(good))
        for args, result in ((tuple(good.argtypes), C.c_uint64),
                             ([C.c_void_p, C.c_uint32] * 3, C.c_uint64),
                             (good.argtypes, C.c_int64),
                             (good.argtypes, C.c_uint32)):
            self.assertRefused(adapter.verify_function,
                               SimpleNamespace(argtypes=args, restype=result))

    def test_07_only_one_captured_capacity_word_can_be_assigned(self):
        before = _single()["roots_hex"]
        original = copy.deepcopy(before)
        update = [{"root": 1, "offset": 29, "data_hex": "2000000000000000"}]
        after = adapter.updated_roots(before, update, request_offset=5)
        self.assertEqual(before, original)
        self.assertEqual(after[0], before[0])
        self.assertEqual(after[2], before[2])
        old_request, new_request = bytes.fromhex(before[1]), bytes.fromhex(after[1])
        self.assertEqual(new_request[:29], old_request[:29])
        self.assertEqual(new_request[29:37], bytes.fromhex("2000000000000000"))
        self.assertEqual(new_request[37:], old_request[37:])
        self.assertEqual(adapter.updated_roots(before, [], request_offset=5), before)
        # The actual adapter source assigns only this validated segment.
        body = self.adapter_source.split("    def apply_updates(self, spec):\n", 1)[1].split(
            "    def close(self):\n", 1)[0]
        self.assertEqual(body.count("C.memmove("), 1)
        self.assertIn('C.memmove(owned.address + change["offset"], data, len(data))', body)
        self.assertNotIn("from_buffer_copy", body)

    def test_08_capacity_assignment_rejects_other_roles_offsets_and_lengths(self):
        roots = _single()["roots_hex"]
        good = {"root": 1, "offset": 29, "data_hex": "2000000000000000"}
        bad_updates = [
            [{**good, "root": 0}], [{**good, "root": 2}], [{**good, "root": True}],
            [{**good, "offset": 28}], [{**good, "offset": 29.0}],
            [{**good, "data_hex": "20" * 7}], [{**good, "data_hex": "20" * 9}],
            [{**good, "data_hex": "aa".upper() * 8}],
            [{**good, "unexpected": 0}], [good, copy.deepcopy(good)], (good,),
        ]
        for updates in bad_updates:
            with self.subTest(updates=updates):
                self.assertRefused(adapter.updated_roots, roots, updates, request_offset=5)
        self.assertRefused(adapter.updated_roots, roots, [], request_offset=True)


    def test_09_three_wrong_outcomes_have_manual_complete_owners(self):
        case = _single()
        expected = (
            ("name-offset19", 24, NAME19_24),
            ("dtype-fixed18", 24, TYPE18_24),
            ("publish-return-plus-u32-range", 4294967320, CORRECT24),
        )
        for name, value, output24 in expected:
            with self.subTest(name=name):
                actual = controls.incorrect_outcome(name, case)
                roots = [
                    case["roots_hex"][0],
                    (b"\xcc" * 5 + bytes.fromhex(REQUEST_AFTER) + b"\xe2" * 11).hex(),
                    (b"\xd7" * 7 + bytes.fromhex(output24) + b"\xa5" * 8 + b"\xdb" * 13).hex(),
                ]
                self.assertEqual(actual, _result(value, roots))
                self.assertEqual([len(bytes.fromhex(x)) for x in roots], [4140, 48, 52])
                if name == "publish-return-plus-u32-range":
                    self.assertEqual(roots, case["expected_roots_after_hex"])
                    self.assertEqual(value & 0xFFFFFFFF, 24)
                else:
                    self.assertEqual(value, 24)
                    self.assertNotEqual(roots, case["expected_roots_after_hex"])

    def test_10_mutations_are_three_exact_reversible_function_windows(self):
        expected = {
            "name-offset19": (
                "ldent_v1_emit_record",
                '  output_name_member:u64 = const() {"value":18}\n',
                '  output_name_member:u64 = const() {"value":19}\n'),
            "dtype-fixed18": (
                "ldent_v1_emit_record",
                "  dtype_delta:u64 = int.sub.wrap(emit_record_bytes,dtype_last)\n",
                '  dtype_delta:u64 = const() {"value":18}\n'),
            "publish-return-plus-u32-range": (
                ENTRY, "  ret(publish_written)\n",
                '  publish_wrong_high:u64 = const() {"value":4294967296}\n'
                "  publish_wrong_result:u64 = int.add.wrap(publish_written,publish_wrong_high)\n"
                "  ret(publish_wrong_result)\n"),
        }
        variants = controls.variants(self.source)
        self.assertEqual(len(variants), 3)
        self.assertEqual({x[0] for x in variants}, set(expected))
        functions = (ENTRY, "ldent_v1_snapshot_word", "ldent_v1_request_word",
                     "ldent_v1_name_check", "ldent_v1_write_word", "ldent_v1_emit_record")

        def function(text, name):
            start = text.index("fn " + name + "(")
            return text[start:text.index("\nend\n", start) + 5]

        for name, changed, witness in variants:
            target, before, after = expected[name]
            self.assertEqual(self.source.count(before), 1)
            self.assertEqual(changed.count(after), 1)
            self.assertEqual(changed.replace(after, before, 1), self.source)
            self.assertEqual(changed, self.source.replace(before, after, 1))
            for other in functions:
                if other != target:
                    self.assertEqual(function(self.source, other), function(changed, other))
            self.assertIs(witness["variant_witness_ordinary_only"], True)
            self.assertNotIn("protection_contract", witness)
            self.assertEqual(witness["roots_hex"], _single()["roots_hex"])
            self.assertEqual(witness["variant_source_scope"]["target_function"], target)
            self.assertEqual(len(witness["variant_source_scope"]["unchanged_other_functions"]), 5)
        self.assertRefused(controls.variants, self.source + "\n")

    def test_11_wrong_expectations_refuse_modified_or_protected_witnesses(self):
        for key, value in (("id", 3.0), ("expected_return_u64", 24.0),
                           ("label", "other"), ("original_c", {}),
                           ("category", "protected")):
            case = _single()
            case[key] = value
            self.assertRefused(controls.incorrect_outcome, "name-offset19", case)
        case = _single()
        case["views"][1]["root"] = True
        self.assertRefused(controls.incorrect_outcome, "dtype-fixed18", case)
        case = _single()
        case["roots_hex"][2] = "00" + case["roots_hex"][2][2:]
        self.assertRefused(controls.incorrect_outcome, "dtype-fixed18", case)
        case = _single()
        case["protection_contract"] = {"views_with_inaccessible_payload": []}
        self.assertRefused(controls.incorrect_outcome, "name-offset19", case)
        self.assertRefused(controls.incorrect_outcome, "not-a-control", _single())

    def test_12_protected_captures_are_exact_ends_and_separate_denials(self):
        rows = controls.protected_cases()
        self.assertEqual(len(rows), 4)
        lengths = ([4128, 32, 24], [4128, 32, 4120],
                   [4128, 31, 24], [4128, 32, 24])
        denied = ([], [], [0, 1, 2], [0, 2])
        returns = (24, 4120, EINVAL, 0)
        for row, sizes, noaccess, value in zip(rows, lengths, denied, returns):
            self.assertEqual(row["lengths"], sizes)
            self.assertEqual(row["expected_return_u64"], value)
            self.assertEqual(row["protection_contract"]["views_with_inaccessible_payload"], noaccess)
            self.assertEqual([view["offset"] for view in row["views"]], [0, 0, 0])
            self.assertEqual([len(bytes.fromhex(x)) for x in row["roots_hex"]], sizes)
            self.assertEqual([len(bytes.fromhex(x)) for x in row["expected_roots_after_hex"]], sizes)
            self.assertEqual(row["protection_contract"]["views_physically_readonly"], [0])
            self.assertEqual(row["protection_contract"]["views_physically_readwrite"], [1, 2])
            self.assertIs(row["protection_contract"]["executed"], False)
        self.assertEqual(rows[0]["expected_roots_after_hex"][2], CORRECT24)
        long_output = bytes.fromhex(rows[1]["expected_roots_after_hex"][2])
        self.assertEqual(long_output[:18], bytes.fromhex("ffffffffffffffffffffffffffffffff1810"))
        self.assertEqual(long_output[18:4113], b"M" * 4095)
        self.assertEqual(long_output[4113], 0)
        self.assertEqual(long_output[4114:4119], b"\xa5" * 5)
        self.assertEqual(long_output[4119], 14)
        self.assertEqual(rows[2]["roots_hex"], rows[2]["expected_roots_after_hex"])
        self.assertEqual(rows[3]["roots_hex"], rows[3]["expected_roots_after_hex"])

    def test_13_declared_plan_contains_48_plus_5_plus_3_and_four(self):
        ordinary = list(adapter.plan(self.source))
        protected = list(adapter.plan(self.source, protected=True))
        self.assertEqual(len(ordinary), 56)
        self.assertEqual([sum(x["group"] == group for x in ordinary)
                          for group in ("ordinary", "retained", "incorrect")], [48, 5, 3])
        self.assertEqual(len(protected), 4)
        self.assertTrue(all(row["group"] == "protected" and row["variant"] == "correct"
                            for row in protected))
        retained = [row for row in ordinary if row["group"] == "retained"]
        self.assertEqual([row["step"] for row in retained], [0, 1, 2, 3, 4])
        self.assertEqual({row["steps"] for row in retained}, {5})
        self.assertEqual(len({row["session"] for row in retained}), 1)
        self.assertRefused(lambda: list(adapter.plan(self.source, protected=1)))

    def test_14_outcomes_check_hand_vectors_against_a_literal_model_double(self):
        case = _single()
        spec = {"group": "ordinary", "variant": "correct", "case": case}
        hand = _result(24, case["expected_roots_after_hex"])
        with mock.patch.object(catalog, "model", return_value=copy.deepcopy(hand)) as fake:
            correct, wanted = adapter.outcomes(spec, copy.deepcopy(case["roots_hex"]))
        fake.assert_called_once_with(case, before_roots_hex=case["roots_hex"])
        self.assertEqual(correct, hand)
        self.assertEqual(wanted, hand)
        for key, value in (("expected_return_u64", 25), ("expected_return_u64", 24.0),
                           ("expected_roots_after_hex", case["roots_hex"])):
            bad = copy.deepcopy(spec)
            bad["case"][key] = value
            with mock.patch.object(catalog, "model", return_value=copy.deepcopy(hand)):
                self.assertRefused(adapter.outcomes, bad, case["roots_hex"])

    def test_15_actual_before_owners_are_never_replaced_by_expected_ones(self):
        case = _single()
        spec = {"group": "ordinary", "variant": "correct", "case": case}
        changed = copy.deepcopy(case["roots_hex"])
        changed[0] = "c0" + changed[0][2:]
        # The real catalog.model mock remains forbidden: refusal must precede it.
        self.assertRefused(adapter.outcomes, spec, changed)


    def test_16_complete_ordinary_memory_has_three_independent_high_owners(self):
        case = _single()
        memory = _physical(case, case["roots_hex"])
        addresses = adapter.verify_memory(memory, case, case["roots_hex"], ALLOCATION,
                                          protected=False, raw=False)
        self.assertEqual(addresses, {0: BASES[0] + 69, 1: BASES[1] + 74, 2: BASES[2] + 79})
        self.assertEqual(adapter.logical_roots(memory), case["roots_hex"])
        self.assertEqual([x["description"]["length"] for x in memory["roots"]], [4140, 48, 52])
        self.assertEqual([x["description"]["bytes"] for x in memory["roots"]], [4273, 186, 195])

    def test_17_whole_owner_prefix_body_suffix_and_snapshot_are_checked(self):
        case = _single()
        good = _physical(case, case["roots_hex"])
        for role in range(3):
            desc = good["roots"][role]["description"]
            for offset in (0, desc["offset"], desc["offset"] + desc["length"]):
                with self.subTest(role=role, offset=offset):
                    bad = copy.deepcopy(good)
                    _poke(bad, role, offset, 0)
                    self.assertRefused(adapter.verify_memory, bad, case, case["roots_hex"],
                                       ALLOCATION, protected=False, raw=False)
        bad = copy.deepcopy(good)
        bad["roots"][0]["complete_hex"] = bad["roots"][0]["complete_hex"][:-2]
        self.assertRefused(adapter.verify_memory, bad, case, case["roots_hex"],
                           ALLOCATION, protected=False, raw=False)

    def test_18_owner_aliasing_and_out_of_owner_views_are_refused(self):
        case = _single()
        good = _physical(case, case["roots_hex"])
        bad = copy.deepcopy(good)
        first, moved = bad["roots"][0]["description"], bad["roots"][2]["description"]
        moved["base"] = first["base"] + first["bytes"] - 10
        moved["body_address"] = moved["base"] + moved["offset"]
        bad["views"][2]["address"] = moved["body_address"] + bad["views"][2]["offset"]
        self.assertRefused(adapter.verify_memory, bad, case, case["roots_hex"],
                           ALLOCATION, protected=False, raw=False)
        for key, value in (("offset", 53), ("length", 53), ("address", BASES[2])):
            bad = copy.deepcopy(good)
            bad["views"][2][key] = value
            self.assertRefused(adapter.verify_memory, bad, case, case["roots_hex"],
                               ALLOCATION, protected=False, raw=False)

    def test_19_memory_metadata_uses_exact_types_and_fixed_flags(self):
        case = _single()
        good = _physical(case, case["roots_hex"])
        bad_rows = []
        for key, value in (("allocation_index", 7.0), ("protected", 0), ("raw", 0)):
            bad = copy.deepcopy(good)
            bad[key] = value
            bad_rows.append(bad)
        for key in ("base", "body_address", "offset", "length", "bytes"):
            bad = copy.deepcopy(good)
            bad["roots"][0]["description"][key] = float(bad["roots"][0]["description"][key])
            bad_rows.append(bad)
        for key, value in (("readonly_mapping", 0), ("protected", 0),
                           ("exact_root_end_prot_none", 0)):
            bad = copy.deepcopy(good)
            bad["roots"][1]["description"][key] = value
            bad_rows.append(bad)
        bad = copy.deepcopy(good)
        bad["roots"][0]["role"] = False
        bad_rows.append(bad)
        bad = copy.deepcopy(good)
        bad["views"][1]["root"] = True
        bad_rows.append(bad)
        for bad in bad_rows:
            self.assertRefused(adapter.verify_memory, bad, case, case["roots_hex"],
                               ALLOCATION, protected=False, raw=False)

    def test_20_protected_memory_requires_guard_geometry_and_readonly_snapshot(self):
        for case in controls.protected_cases():
            memory = _physical(case, case["roots_hex"], protected=True)
            adapter.verify_memory(memory, case, case["roots_hex"], ALLOCATION,
                                  protected=True, raw=False)
            for role, owner in enumerate(memory["roots"]):
                desc = owner["description"]
                self.assertEqual(desc["offset"] + desc["length"], desc["bytes"])
                self.assertEqual(desc["base"] % 4096, 0)
                self.assertIs(desc["readonly_mapping"], role == 0)
                self.assertIs(desc["exact_root_end_prot_none"], True)
        case = controls.protected_cases()[0]
        good = _physical(case, case["roots_hex"], protected=True)
        for key, value in (("readonly_mapping", False), ("exact_root_end_prot_none", False),
                           ("base", BASES[0] + 1), ("bytes", 4096)):
            bad = copy.deepcopy(good)
            bad["roots"][0]["description"][key] = value
            self.assertRefused(adapter.verify_memory, bad, case, case["roots_hex"],
                               ALLOCATION, protected=True, raw=False)

    def test_21_protected_guard_pages_must_not_overlap_other_owners(self):
        case = controls.protected_cases()[0]
        bad = _physical(case, case["roots_hex"], protected=True)
        first, moved = bad["roots"][0]["description"], bad["roots"][2]["description"]
        moved["base"] = first["base"] + first["bytes"] + 4096
        moved["body_address"] = moved["base"] + moved["offset"]
        bad["views"][2]["address"] = moved["body_address"]
        self.assertRefused(adapter.verify_memory, bad, case, case["roots_hex"],
                           ALLOCATION, protected=True, raw=False)

    def test_22_permission_events_bind_real_role_order_span_mask_and_return(self):
        case = controls.protected_cases()[2]
        spec = {"group": "protected", "variant": "correct", "case": case}
        memory = _physical(case, case["roots_hex"], protected=True)
        events = _permission_events(case, memory)
        self.assertEqual([(x["phase"], x["root"], x["protection"]) for x in events],
                         [("deny", 0, 0), ("deny", 1, 0), ("deny", 2, 0),
                          ("restore", 2, 3), ("restore", 1, 3), ("restore", 0, 1)])
        adapter.verify_permissions(events, spec, memory, protected=True)
        bad_lists = [events[:-1], list(reversed(events))]
        for number, key, value in ((0, "return", False), (0, "index", 0.0),
                                   (0, "address", events[0]["address"] + 4096),
                                   (0, "bytes", events[0]["bytes"] - 4096),
                                   (3, "protection", 1)):
            bad = copy.deepcopy(events)
            bad[number][key] = value
            bad_lists.append(bad)
        for bad in bad_lists:
            self.assertRefused(adapter.verify_permissions, bad, spec, memory, protected=True)

    def test_23_logical_no_read_metadata_never_drives_native_denial(self):
        case = controls.protected_cases()[0]
        case["expected_no_payload_read_views"] = [0, 1, 2]
        self.assertEqual(case["protection_contract"]["views_with_inaccessible_payload"], [])
        spec = {"group": "protected", "variant": "correct", "case": case}
        memory = _physical(case, case["roots_hex"], protected=True)
        adapter.verify_permissions([], spec, memory, protected=True)
        for roles in ([False, 1, 2], [0, 0], [2, 0], (0, 1, 2)):
            bad = copy.deepcopy(spec)
            bad["case"]["protection_contract"]["views_with_inaccessible_payload"] = roles
            self.assertRefused(adapter.verify_permissions, [], bad, memory, protected=True)
        ordinary = {"group": "ordinary", "variant": "correct", "case": _single()}
        adapter.verify_permissions([], ordinary, _physical(_single(), _single()["roots_hex"]),
                                   protected=False)
        ordinary["case"]["protection_contract"] = {"views_with_inaccessible_payload": []}
        self.assertRefused(adapter.verify_permissions, [], ordinary,
                           _physical(_single(), _single()["roots_hex"]), protected=False)


    def test_24_saved_row_binds_complete_bytes_six_words_and_text(self):
        case = _single()
        spec = {"group": "ordinary", "variant": "correct", "case": case}
        hand = _result(24, case["expected_roots_after_hex"])
        row = _saved_row(spec, case["roots_hex"], case["expected_roots_after_hex"], 24)
        result = self.check_row(row, spec, hand, hand)
        self.assertEqual(result["full_return_u64"], 24)
        self.assertEqual(result["logical_after_roots_hex"], case["expected_roots_after_hex"])
        self.assertIs(result["correct_semantics_matched"], True)
        self.assertEqual(result["permission_calls"], 0)
        self.assertEqual(result["original_c_calls"], 0)

    def test_25_saved_row_rejects_typed_scope_argv_binding_and_owner_damage(self):
        case = _single()
        spec = {"group": "ordinary", "variant": "correct", "case": case}
        hand = _result(24, case["expected_roots_after_hex"])
        good = _saved_row(spec, case["roots_hex"], case["expected_roots_after_hex"], 24)
        mutations = [
            lambda x: x.update(index=True),
            lambda x: x.update(index=11.0),
            lambda x: x.update(index=12),
            lambda x: x.update(original_c={"called": True}),
            lambda x: x.update(comparison="original-C-syscall"),
            lambda x: x.update(extra=0),
            lambda x: x["hia"].update(called=False),
            lambda x: x["hia"].update(entry="another_entry"),
            lambda x: x["hia"].update(value=True),
            lambda x: x["hia"].update(value=24.0),
            lambda x: x["hia"].update(value=25),
            lambda x: x["hia"]["signature"].update(result="unsigned-int32"),
            lambda x: x["hia"]["argv"].__setitem__(0, x["hia"]["argv"][0] + 1),
            lambda x: x["hia"]["argv"].__setitem__(3, 31),
            lambda x: x["hia"]["library_before"].update(text_sha256="00" * 32),
            lambda x: x["hia"]["library_after"].update(file_sha256="00" * 32),
            lambda x: x["hia"]["library_after"].update(file_bytes=12345.0),
            lambda x: x.update(permission_events=[{"return": 0}]),
        ]
        for index, change in enumerate(mutations):
            with self.subTest(mutation=index):
                bad = copy.deepcopy(good)
                change(bad)
                self.assertRefused(self.check_row, bad, spec, hand, hand, index=11)
        bad = copy.deepcopy(good)
        _poke(bad["hia"]["after"], 2, 79 + 7 + 23, 0xA5)
        self.assertRefused(self.check_row, bad, spec, hand, hand)
        bad = copy.deepcopy(good)
        bad["hia"]["before"]["views"][1]["offset"] = 6
        self.assertRefused(self.check_row, bad, spec, hand, hand)

    def test_26_owner_only_and_wide_wrong_records_remain_distinguishable(self):
        case = _single()
        correct = _result(24, case["expected_roots_after_hex"])
        for name, value, output24 in (
            ("name-offset19", 24, NAME19_24),
            ("dtype-fixed18", 24, TYPE18_24),
            ("publish-return-plus-u32-range", 4294967320, CORRECT24),
        ):
            wrong_roots = [
                case["roots_hex"][0],
                (b"\xcc" * 5 + bytes.fromhex(REQUEST_AFTER) + b"\xe2" * 11).hex(),
                (b"\xd7" * 7 + bytes.fromhex(output24) + b"\xa5" * 8 + b"\xdb" * 13).hex(),
            ]
            spec = {"group": "incorrect", "variant": name, "case": copy.deepcopy(case)}
            wanted = _result(value, wrong_roots)
            row = _saved_row(spec, case["roots_hex"], wrong_roots, value)
            result = self.check_row(row, spec, correct, wanted)
            self.assertIs(result["correct_semantics_matched"], False)
            self.assertEqual(result["full_return_u64"], value)
            bad = copy.deepcopy(row)
            if name == "publish-return-plus-u32-range":
                bad["hia"]["value"] = 24
            else:
                bad["hia"]["after"] = _physical(case, case["expected_roots_after_hex"])
            self.assertRefused(self.check_row, bad, spec, correct, wanted)

    def test_27_protected_saved_refusal_requires_all_six_permission_events(self):
        case = controls.protected_cases()[2]
        spec = {"group": "protected", "variant": "correct", "case": case}
        hand = _result(EINVAL, case["roots_hex"])
        row = _saved_row(spec, case["roots_hex"], case["roots_hex"], EINVAL, protected=True)
        result = self.check_row(row, spec, hand, hand, protected=True)
        self.assertEqual(result["permission_calls"], 6)
        self.assertEqual(result["full_return_u64"], EINVAL)
        for change in (
            lambda x: x["permission_events"].pop(),
            lambda x: x["permission_events"][3].update(protection=1),
            lambda x: x["hia"].update(value=EINVAL & 0xFFFFFFFF),
        ):
            bad = copy.deepcopy(row)
            change(bad)
            self.assertRefused(self.check_row, bad, spec, hand, hand, protected=True)

    def test_28_five_retained_steps_carry_manual_actual_snapshots(self):
        rows = self.make_retained_rows()
        self.assertEqual([item[4] for item in rows], [24, 24, EINVAL, 32, 0])
        assignments = []
        previous = None
        for spec, row, before, after, value, updates in rows:
            hand = _result(value, after)
            self.check_row(row, spec, hand, hand)
            self.assertEqual(adapter.logical_roots(row["hia"]["before"]), before)
            self.assertEqual(adapter.logical_roots(row["hia"]["after"]), after)
            if previous is not None:
                result = adapter.verify_retained_transition(previous, row)
                self.assertEqual(result, {"transition": True, "caller_assignments": len(updates)})
            assignments.extend(updates)
            previous = row
        self.assertEqual(assignments, [{"root": 1, "offset": 29,
                                       "data_hex": "2000000000000000"}])
        for number in (2, 4):
            self.assertEqual(rows[number][2], rows[number][3])
        self.assertTrue(all(item[2][0] == rows[0][2][0] for item in rows))
        self.assertTrue(all(item[3][0] == rows[0][2][0] for item in rows))

    def test_29_retained_actual_owner_reset_and_extra_assignments_are_rejected(self):
        rows = self.make_retained_rows()
        prior = rows[2][1]
        good = rows[3][1]
        adapter.verify_retained_transition(prior, good)
        for role in range(3):
            bad = copy.deepcopy(good)
            at = bad["hia"]["before"]["roots"][role]["description"]["offset"]
            _poke(bad["hia"]["before"], role, at, 0)
            self.assertRefused(adapter.verify_retained_transition, prior, bad)
        for key, value in (("root", 0), ("offset", 28), ("data_hex", "00" * 8)):
            bad = copy.deepcopy(good)
            bad["spec"]["case"]["caller_updates"][0][key] = value
            self.assertRefused(adapter.verify_retained_transition, prior, bad)
        bad = copy.deepcopy(good)
        bad["spec"]["case"]["caller_updates"].append(
            copy.deepcopy(bad["spec"]["case"]["caller_updates"][0]))
        self.assertRefused(adapter.verify_retained_transition, prior, bad)
        bad = copy.deepcopy(good)
        bad["spec"]["step"] = 4
        self.assertRefused(adapter.verify_retained_transition, prior, bad)

    def test_30_locally_consistent_relocation_fails_retained_identity(self):
        rows = self.make_retained_rows()
        prior = rows[0][1]
        spec, row, _, after, value, _ = rows[1]
        moved = copy.deepcopy(row)
        for when in ("before", "after"):
            memory = moved["hia"][when]
            for owner in memory["roots"]:
                owner["description"]["base"] += 1 << 33
                owner["description"]["body_address"] += 1 << 33
            for view in memory["views"]:
                view["address"] += 1 << 33
        for word in (0, 2, 4):
            moved["hia"]["argv"][word] += 1 << 33
        hand = _result(value, after)
        self.check_row(moved, spec, hand, hand)
        self.assertRefused(adapter.verify_retained_transition, prior, moved)


    def test_31_first_ordinary_saved_control_has_nonempty_complete_owners(self):
        spec = list(adapter.plan(self.source))[0]
        case = spec["case"]
        self.assertEqual((spec["group"], spec["variant"], case["label"]),
                         ("ordinary", "correct", "empty-zero-views"))
        self.assertEqual(case["lengths"], [0, 32, 0])
        before = [
            (b"\xc1" * 3 + b"\xe9" * 9).hex(),
            (b"\xcc" * 5 + _request(0, 0, U64, 0) + b"\xe2" * 11).hex(),
            (b"\xd7" * 7 + b"\xdb" * 13).hex(),
        ]
        self.assertEqual(case["roots_hex"], before)
        self.assertEqual(case["expected_roots_after_hex"], before)
        self.assertEqual([len(bytes.fromhex(x)) for x in before], [12, 48, 20])
        row = _saved_row(spec, before, before, 0, index=0)
        hand = _result(0, before)
        self.check_row(row, spec, hand, hand)
        # collect_candidates selects this first correct row for "allocated".
        # Each driver's body-byte corruption addresses an existing OWNER byte
        # even though snapshot/output VIEW lengths are zero.
        for role in range(3):
            desc = row["hia"]["before"]["roots"][role]["description"]
            self.assertLess(desc["offset"], desc["bytes"])
            self.assertGreater(desc["length"], 0)
            bad = copy.deepcopy(row)
            body = bytes.fromhex(bad["hia"]["before"]["roots"][role]["complete_hex"])
            _poke(bad["hia"]["before"], role, desc["offset"], body[desc["offset"]] ^ 1)
            self.assertRefused(self.check_row, bad, spec, hand, hand)

    def test_32_first_protected_saved_control_tags_have_the_needed_bytes(self):
        plan = list(adapter.plan(self.source, protected=True))
        self.assertEqual([row["case"]["label"] for row in plan], [
            "protected-single-a-exact-end", "protected-max-name-exact-end",
            "protected-request31-no-payload-access", "protected-eof-no-snapshot-output-access"])
        rows = []
        for index, spec in enumerate(plan):
            case = spec["case"]
            rows.append(_saved_row(spec, case["roots_hex"], case["expected_roots_after_hex"],
                                   case["expected_return_u64"], index=index, protected=True))
        allocated = rows[0]
        written = next(row for row in rows if 0 < row["hia"]["value"] < (1 << 63))
        refusal = next(row for row in rows if row["hia"]["value"] >= (1 << 63))
        permission = next(row for row in rows if row["permission_events"])
        self.assertIs(allocated, written)
        self.assertEqual(allocated["spec"]["case"]["lengths"], [4128, 32, 24])
        self.assertEqual(allocated["hia"]["value"], 24)
        self.assertEqual(allocated["spec"]["case"]["protection_contract"][
                         "views_with_inaccessible_payload"], [])
        self.assertIs(refusal, permission)
        self.assertEqual(refusal["spec"]["case"]["lengths"], [4128, 31, 24])
        self.assertEqual(len(permission["permission_events"]), 6)
        self.assertEqual({key: permission["permission_events"][3][key]
                          for key in ("phase", "root", "protection")},
                         {"phase": "restore", "root": 2, "protection": 3})
        self.assertEqual(len(rows[3]["permission_events"]), 4)
        output = bytes.fromhex(allocated["spec"]["case"]["expected_roots_after_hex"][2])
        for offset in (0, 8, 16, 18, 19, 20, 23):
            self.assertLess(offset, len(output))
        self.assertEqual((output[18], output[19], output[20], output[23]), (97, 0, 165, 8))

    def test_33_control_source_entry_points_do_not_load_or_execute(self):
        paths = controls.source_paths(ROOT)
        self.assertEqual([str(path.relative_to(ROOT)) for path in paths], sorted([
            "compatibility/native-linux-dirent-batch-v1-abi.json",
            "compatibility/native-linux-dirent-batch-v1-linux-source-lock.json",
            "src/linux_dirent_batch_v1.hepta",
            "tests/linux_dirent_batch_v1_cases.py",
            "tests/linux_dirent_batch_v1_native_cases.py",
        ]))
        report = controls.verify_inputs(ROOT)
        self.assertEqual(report["status"], "SOURCE_DEFINITIONS_BOUND")
        self.assertEqual((report["variant_count"], report["protected_count"]), (3, 4))
        self.assertEqual([row["wrong_return_u64"] for row in report["variants"]],
                         [24, 24, 4294967320])
        self.assertEqual(report["ordinary_witness"]["full_owner_lengths"], [4140, 48, 52])
        self.assertIs(report["ordinary_witness"]["protected_mapping_allowed"], False)
        self.assertIsNone(report["original_c"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
