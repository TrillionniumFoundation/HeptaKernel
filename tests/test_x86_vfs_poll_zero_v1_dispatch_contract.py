# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic contracts for the real three-mutbuf dispatcher adapter.

Prepared as SOURCE ONLY: this author did not import, parse or execute it.
The frozen dispatcher catalog supplies independent literal expected bytes.
Physical snapshots and binding dictionaries below are synthetic fixtures,
not native observations. No leaf/model/outcomes result constructs an
expectation. No Buffers, Allocation, loader, Popen or target is called.

When root explicitly runs this file later, native allocation, loading and
process entrypoints are replaced by rejecting spies. The tests only inspect
type objects and run pure Python fixture/record validators. A verifier's
hia_calls=1 result describes a synthetic record; it is never a new HIA call.
The independent driver must supply its frozen spec and trusted text binding;
this contract does not replace the 23-object build/source/loaded-text gate.
"""

from __future__ import annotations

from contextlib import ExitStack
from copy import deepcopy
import ctypes as C
import hashlib
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))


def forbidden_native_action(*args, **kwargs):
    raise AssertionError("synthetic dispatcher contract attempted a native action")


def loader_and_process_guards(stack):
    targets = ((C, "CDLL"), (C, "PyDLL"), (C, "_dlopen"),
               (C.cdll, "LoadLibrary"), (C.pydll, "LoadLibrary"),
               (subprocess, "Popen"))
    return [stack.enter_context(patch.object(owner, name,
                                             side_effect=forbidden_native_action))
            for owner, name in targets]


with ExitStack() as _import_scope:
    _import_spies = loader_and_process_guards(_import_scope)
    import x86_vfs_poll_zero_v1_dispatch_adapter as adapter
    for _spy in _import_spies:
        if _spy.call_count:
            raise AssertionError("adapter import attempted loading or process creation")
del _import_scope, _import_spies, _spy

ENTRY = "native_linux_vfs_dispatch"
U64 = 18446744073709551615
EIO = 18446744073709551611
ENOSYS = 18446744073709551578
CANDIDATE_BLOB = "0995ecdad841107b4f1ab7f003ea6b360c37a9ac"
ORIGINAL_BLOB = "f353cd7c91e2a376de177b3787416d5c3fcfa7d2"
BASES = (0x123400000000, 0x123500000000, 0x123600000000)
SIGNATURE = {
    "entry": ENTRY,
    "parameters": ["mutable-void-pointer", "unsigned-size_t64"] * 3,
    "result": "unsigned-u64",
}


def spec_fixture(case, *, original=False):
    return {"group": "original-router-control" if original else "candidate",
            "variant": "original" if original else "candidate",
            "case": deepcopy(case)}


def binding_fixture(*, original=False):
    return {"fixture_kind": "synthetic-no-native-library-loaded",
            "subject_source_git_blob": ORIGINAL_BLOB if original else CANDIDATE_BLOB,
            "text_label": "original-router" if original else "candidate-router",
            "entry": ENTRY}


def physical_snapshot(case, logical, index):
    """Pack a complete synthetic allocation; never allocate native memory."""
    roots, views = [], []
    for role, encoded in enumerate(logical):
        body = bytes.fromhex(encoded)
        start = 64 + (index * 3 + role * 5) % 16
        whole = bytes([0x91 + role]) * start + body + bytes([0xB1 + role]) * 64
        description = {
            "base": BASES[role], "body_address": BASES[role] + start,
            "offset": start, "length": len(body), "bytes": len(whole),
            "protected": False, "readonly_mapping": False,
            "exact_root_end_prot_none": False,
        }
        roots.append({"role": role, "description": description,
                      "complete_hex": whole.hex()})
        views.append({"root": role, "offset": 0, "length": case["lengths"][role],
                      "address": BASES[role] + start})
    return {"allocation_index": index, "protected": False, "raw": False,
            "roots": roots, "views": views}


def record_fixture(spec, *, index=None, binding=None):
    case = spec["case"]
    index = case["id"] if index is None else index
    original = spec["variant"] == "original"
    binding = binding_fixture(original=original) if binding is None else binding
    before = physical_snapshot(case, case["roots_hex"], index)
    after = physical_snapshot(case, case["expected_roots_after_hex"], index)
    words = [part for view in before["views"]
             for part in (view["address"], view["length"])]
    return {
        "index": index, "spec": deepcopy(spec),
        "hia": {
            "called": True, "entry": ENTRY, "signature": deepcopy(SIGNATURE),
            "argv": words, "before": before, "after": after,
            "value": case["expected_return_u64"],
            "library_before": deepcopy(binding), "library_after": deepcopy(binding),
        },
        "comparison": "independent-literal-dispatcher-fixtures",
        "original_c": None,
    }


def assign(row, path, value):
    node = row
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value


def change_byte(memory, role, position, value):
    raw = bytearray.fromhex(memory["roots"][role]["complete_hex"])
    raw[position] = value
    memory["roots"][role]["complete_hex"] = raw.hex()


def move_owner(memory, role, delta):
    description = memory["roots"][role]["description"]
    description["base"] += delta
    description["body_address"] += delta
    memory["views"][role]["address"] += delta


class DispatchContract(unittest.TestCase):
    def setUp(self):
        self.guards = ExitStack()
        self.addCleanup(self.guards.close)
        self.spies = loader_and_process_guards(self.guards)
        for owner, name in ((adapter, "Buffers"), (adapter.transport, "Allocation"),
                            (adapter.transport, "Buffers"),
                            (adapter.transport, "SealedLibrary")):
            self.spies.append(self.guards.enter_context(
                patch.object(owner, name, side_effect=forbidden_native_action)))
        # Only the independent literal-byte constructors are called here.
        self.inventory = adapter.cases.cases()
        self.by_label = {row["label"]: row for row in self.inventory}
        self.control = adapter.cases.original_control_case()

    def tearDown(self):
        for spy in self.spies:
            spy.assert_not_called()

    def case(self, label):
        return deepcopy(self.by_label[label])

    def accept(self, spec, row=None, *, index=None, binding=None):
        index = spec["case"]["id"] if index is None else index
        binding = binding_fixture(original=spec["variant"] == "original") if binding is None else binding
        row = record_fixture(spec, index=index, binding=binding) if row is None else row
        return adapter.verify_row(row, spec, index, binding)

    def reject(self, spec, row, message=None, *, index=None, binding=None):
        context = self.assertRaisesRegex(ValueError, message) if message else self.assertRaises(ValueError)
        with context:
            self.accept(spec, row, index=index, binding=binding)

    def test_exact_source_and_candidate_identities(self):
        identities = (
            ("tests/x86_vfs_poll_zero_v1_dispatch_adapter.py", 11186,
             "0cc717e605daacee7f40e5ae249b33815545c46b4ac0757c049f0d23cb5bbad1"),
            ("tests/x86_vfs_poll_zero_v1_dispatch_cases.py", 14170,
             "beedaba48fe4d50fd190be15dd0dbb87e21622c73b2fafb4383af171157f7b3e"),
        )
        for name, size, digest in identities:
            with self.subTest(path=name):
                raw = (ROOT / name).read_bytes()
                self.assertEqual(len(raw), size)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
        self.assertEqual(adapter.cases.CANDIDATE_DISPATCHER_GIT_BLOB, CANDIDATE_BLOB)
        self.assertEqual(adapter.cases.ORIGINAL_DISPATCHER_GIT_BLOB, ORIGINAL_BLOB)

    def test_three_mutable_views_and_size_t64_signature(self):
        self.assertEqual(adapter.signature(), SIGNATURE)
        self.assertEqual(adapter.hia_exports(),
                         {ENTRY: {"parameters": [7, 7, 7], "effects": 14}})
        changed = adapter.signature()
        changed["parameters"][0] = "readonly-void-pointer"
        self.assertEqual(adapter.signature(), SIGNATURE)
        parameters, result = adapter.ctypes_signature()
        self.assertEqual(parameters, [C.c_void_p, C.c_size_t] * 3)
        self.assertIs(result, C.c_uint64)
        # A namespace with type objects is not a native callable.
        adapter.verify_function(SimpleNamespace(argtypes=parameters, restype=result))
        for bad in (
            SimpleNamespace(argtypes=parameters[:-1], restype=C.c_uint64),
            SimpleNamespace(argtypes=tuple(parameters), restype=C.c_uint64),
            SimpleNamespace(argtypes=[C.c_void_p, C.c_uint32] * 3, restype=C.c_uint64),
            SimpleNamespace(argtypes=parameters, restype=C.c_int64),
        ):
            with self.subTest(declaration=str(bad)):
                with self.assertRaises(ValueError):
                    adapter.verify_function(bad)
        with patch.object(adapter.C, "sizeof", return_value=4):
            with self.assertRaisesRegex(ValueError, "LP64"):
                adapter.ctypes_signature()

    def test_exact85_and_separate_original_control_plan(self):
        ordinary = list(adapter.plan())
        with_control = list(adapter.plan(original_control=True))
        self.assertEqual(len(ordinary), 85)
        self.assertEqual([row["case"]["id"] for row in ordinary], list(range(85)))
        self.assertEqual([row["case"] for row in ordinary], self.inventory)
        self.assertTrue(all(row["group"] == row["variant"] == "candidate" for row in ordinary))
        self.assertEqual(sum(row["case"]["category"] == "poll" for row in ordinary), 28)
        self.assertEqual(len(with_control), 86)
        self.assertEqual(with_control[:85], ordinary)
        self.assertEqual(with_control[-1], {
            "group": "original-router-control", "variant": "original", "case": self.control,
        })
        self.assertEqual(self.control["id"], 85)
        for flag in (1, 0, None, "yes"):
            with self.subTest(flag=flag):
                with self.assertRaises(ValueError):
                    list(adapter.plan(original_control=flag))

    def test_plan_refuses_missing_duplicate_or_nonliteral_inventory(self):
        for kind in ("missing", "duplicate-id", "duplicate-label", "boolean-id"):
            changed = deepcopy(self.inventory)
            if kind == "missing":
                changed.pop()
            elif kind == "duplicate-id":
                changed[1]["id"] = 0
            elif kind == "duplicate-label":
                changed[1]["label"] = changed[0]["label"]
            else:
                changed[1]["id"] = True
            with self.subTest(kind=kind):
                with patch.object(adapter.cases, "cases", return_value=changed):
                    with self.assertRaises(ValueError):
                        list(adapter.plan())
        for key, value in (("id", 84), ("category", "candidate")):
            changed = deepcopy(self.control)
            changed[key] = value
            with self.subTest(control_field=key):
                with patch.object(adapter.cases, "original_control_case", return_value=changed):
                    with self.assertRaises(ValueError):
                        list(adapter.plan(original_control=True))

    def test_case_schema_lengths_and_full_return_types(self):
        case = self.case("poll-single-last-record-arena-4192")
        self.assertIs(adapter.validate_case(case), case)
        changes = (
            (("id",), True), (("label",), 17), (("category",), False),
            (("entry",), "native_vfs_poll_zero_v1"),
            (("lengths", 0), True), (("lengths", 1), 4096),
            (("lengths", 2), -1), (("expected_return_u64",), True),
            (("expected_return_u64",), -1), (("expected_return_u64",), U64 + 1),
            (("roots_hex", 0), case["roots_hex"][0].upper()),
            (("expected_roots_after_hex", 2), case["expected_roots_after_hex"][2][:-2]),
        )
        for path, value in changes:
            changed = deepcopy(case)
            assign(changed, path, value)
            with self.subTest(path=path, value_type=type(value).__name__):
                with self.assertRaises(ValueError):
                    adapter.validate_case(changed)
        for kind in ("extra", "missing", "tuple-lengths", "short-roots"):
            changed = deepcopy(case)
            if kind == "extra":
                changed["model_result"] = 1
            elif kind == "missing":
                del changed["expected_roots_after_hex"]
            elif kind == "tuple-lengths":
                changed["lengths"] = tuple(changed["lengths"])
            else:
                changed["roots_hex"].pop()
            with self.subTest(kind=kind):
                with self.assertRaises(ValueError):
                    adapter.validate_case(changed)

    def test_full_u64_return_and_all_six_argument_words(self):
        case = self.case("poll-single-last-record-arena-33288")
        addresses = {0: BASES[0] + 64, 1: BASES[1] + 69, 2: BASES[2] + 74}
        self.assertEqual(adapter.argument_words(case, addresses),
                         [BASES[0] + 64, 224, BASES[1] + 69, 33288,
                          BASES[2] + 74, 9024])
        for value in (0, 1, 4294967297, 1 << 63, EIO, U64):
            self.assertEqual(adapter.typed_return(value), value)
        for value in (False, True, -1, U64 + 1, 1.0, "1"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    adapter.typed_return(value)
        for bad in ({0: 0, 1: BASES[1], 2: BASES[2]},
                    {0: U64 - 223, 1: BASES[1], 2: BASES[2]},
                    {0: True, 1: BASES[1], 2: BASES[2]},
                    {False: BASES[0], 1: BASES[1], 2: BASES[2]},
                    {0: BASES[0], 1: BASES[1]}):
            with self.subTest(addresses=bad):
                with self.assertRaises(ValueError):
                    adapter.argument_words(case, bad)

    def test_all85_literals_and_one_control_accept_as_synthetic_records(self):
        specs = [spec_fixture(row) for row in self.inventory]
        specs.append(spec_fixture(self.control, original=True))
        accepted = 0
        for spec in specs:
            with self.subTest(id=spec["case"]["id"], label=spec["case"]["label"]):
                result = self.accept(spec)
                self.assertEqual(result, {
                    "group": spec["group"], "category": spec["case"]["category"],
                    "variant": spec["variant"], "hia_calls": 1,
                    "original_c_calls": 0, "complete_owners_observed": 3,
                    "full_return_u64": spec["case"]["expected_return_u64"],
                })
                accepted += 1
        self.assertEqual(accepted, 86)  # Synthetic validator records, zero native calls.

    def test_original_route_control_is_separate_and_discriminating(self):
        candidate = self.case("poll-single-last-record-arena-4192")
        original = deepcopy(self.control)
        self.assertEqual(candidate["roots_hex"], original["roots_hex"])
        self.assertEqual(candidate["expected_return_u64"], 1)
        self.assertEqual(original["expected_return_u64"], ENOSYS)
        candidate_user = bytes.fromhex(candidate["expected_roots_after_hex"][1])
        original_user = bytes.fromhex(original["expected_roots_after_hex"][1])
        self.assertEqual(candidate_user[4094:4096], b"\x45\x01")
        self.assertEqual(original_user[4094:4096], b"\x5A\xA5")
        self.assertEqual(original["expected_roots_after_hex"][1:], original["roots_hex"][1:])
        spec = spec_fixture(original, original=True)
        row = record_fixture(spec)
        row["hia"]["value"] = 1
        self.reject(spec, row, "full u64 result differs")
        row = record_fixture(spec)
        row["hia"]["after"] = physical_snapshot(
            original, candidate["expected_roots_after_hex"], original["id"])
        self.reject(spec, row, "full owner bytes differ")

    def test_positive_and_negative_number_normalization_is_exact(self):
        for label, expected_high in (
            ("unknown-positive-low32-arena-4192", b"\0" * 4),
            ("unknown-negative-low32-arena-33288", b"\xFF" * 4),
            ("poll-single-last-record-arena-33272", b"\0" * 4),
        ):
            case = self.case(label)
            before = bytes.fromhex(case["roots_hex"][0])
            after = bytes.fromhex(case["expected_roots_after_hex"][0])
            with self.subTest(label=label):
                self.assertEqual(after[:4], before[:4])
                self.assertEqual(after[4:8], expected_high)
                self.assertEqual(after[8:], before[8:])
                self.assertNotEqual(after[4:8], before[4:8])
                spec = spec_fixture(case)
                row = record_fixture(spec)
                desc = row["hia"]["after"]["roots"][0]["description"]
                raw = bytearray.fromhex(row["hia"]["after"]["roots"][0]["complete_hex"])
                raw[desc["offset"] + 4:desc["offset"] + 8] = before[4:8]
                row["hia"]["after"]["roots"][0]["complete_hex"] = raw.hex()
                self.reject(spec, row, "full owner bytes differ")
                wrong_sign = record_fixture(spec)
                position = wrong_sign["hia"]["after"]["roots"][0]["description"]["offset"] + 4
                change_byte(wrong_sign["hia"]["after"], 0, position, expected_high[0] ^ 0xFF)
                self.reject(spec, wrong_sign, "full owner bytes differ")

    def test_outer_shape_refusal_precedes_normalization_and_preserves_all_owners(self):
        rows = [row for row in self.inventory if row["category"] == "outer-shape"]
        self.assertEqual(len(rows), 6)
        for case in rows:
            with self.subTest(id=case["id"]):
                self.assertEqual(case["expected_return_u64"], EIO)
                self.assertEqual(case["expected_roots_after_hex"], case["roots_hex"])
                spec = spec_fixture(case)
                row = record_fixture(spec)
                position = row["hia"]["after"]["roots"][0]["description"]["offset"] + 4
                change_byte(row["hia"]["after"], 0, position, 0)
                self.reject(spec, row, "full owner bytes differ")
                for value in (-5, 4294967291):
                    truncated = record_fixture(spec)
                    truncated["hia"]["value"] = value
                    self.reject(spec, truncated)

    def test_poll_publication_retains_namespace_arena_tail_and_pin_tail(self):
        for size in (4192, 33264, 33272, 33288):
            case = self.case("poll-single-last-record-arena-" + str(size))
            before = [bytes.fromhex(value) for value in case["roots_hex"]]
            after = [bytes.fromhex(value) for value in case["expected_roots_after_hex"]]
            with self.subTest(arena_size=size):
                self.assertEqual(after[0][128:224], b"\xD3" * 96)
                self.assertEqual(after[0][128:], before[0][128:])
                self.assertEqual(after[1][4096:], b"\xA7" * (size - 4096))
                self.assertEqual(after[2][8992:9024], b"\xF3" * 32)
                self.assertEqual(after[2], before[2])
                spec = spec_fixture(case)
                positions = ((0, 128), (0, 223), (1, 4096), (1, size - 1),
                             (2, 8992), (2, 9023))
                for role, offset in positions:
                    row = record_fixture(spec)
                    memory = row["hia"]["after"]
                    absolute = memory["roots"][role]["description"]["offset"] + offset
                    change_byte(memory, role, absolute, after[role][offset] ^ 1)
                    self.reject(spec, row, "full owner bytes differ")

    def test_nonpoll_output_bytes_and_reply_extent_are_literal(self):
        for label, offset, expected in (
            ("fionread-16-bytes-arena-33288", 31, b"\x10\0\0\0"),
            ("fionread-past-eof-minus-four-arena-33288", 31, b"\xFC\xFF\xFF\xFF"),
            ("fcntl-getfd-cloexec-one-arena-33288", 4096, b"\x01" + b"\0" * 95),
            ("close-range-invalid-order-before-state-arena-33288", 4096,
             b"\xEA" + b"\xFF" * 7 + b"\0" * 88),
            ("close-range-unshare-before-state-arena-33288", 4096,
             b"\xA1" + b"\xFF" * 7 + b"\0" * 88),
        ):
            case = self.case(label)
            before = [bytes.fromhex(value) for value in case["roots_hex"]]
            after = [bytes.fromhex(value) for value in case["expected_roots_after_hex"]]
            with self.subTest(label=label):
                self.assertEqual(after[1][offset:offset + len(expected)], expected)
                self.assertEqual(after[1][:offset], before[1][:offset])
                self.assertEqual(after[1][offset + len(expected):],
                                 before[1][offset + len(expected):])
                self.assertEqual(after[2], before[2])
                self.assertEqual(after[0][8:], before[0][8:])
                spec = spec_fixture(case)
                row = record_fixture(spec)
                memory = row["hia"]["after"]
                where = memory["roots"][1]["description"]["offset"] + offset + len(expected)
                # Adjacent byte belongs to the preserved user/reply/extended tail.
                change_byte(memory, 1, where, after[1][offset + len(expected)] ^ 1)
                self.reject(spec, row, "full owner bytes differ")

    def test_saved_row_entry_type_binding_and_six_word_tampering_is_rejected(self):
        spec = spec_fixture(self.case("poll-single-last-record-arena-4192"))
        clean = record_fixture(spec)
        changes = (
            (("index",), spec["case"]["id"] + 1),
            (("index",), True),
            (("spec", "variant"), "original"),
            (("spec", "case", "expected_return_u64"), 0),
            (("comparison",), "independent-hand-vectors-and-model"),
            (("original_c",), {"called": True}),
            (("hia", "called"), 1),
            (("hia", "called"), False),
            (("hia", "entry"), "native_vfs_poll_zero_v1"),
            (("hia", "signature", "parameters", 0), "readonly-void-pointer"),
            (("hia", "signature", "parameters", 4), "readonly-void-pointer"),
            (("hia", "signature", "parameters", 1), "unsigned-u32"),
            (("hia", "signature", "result"), "signed-i32"),
            (("hia", "argv", 0), clean["hia"]["argv"][0] & 0xFFFFFFFF),
            (("hia", "argv", 2), clean["hia"]["argv"][2] & 0xFFFFFFFF),
            (("hia", "argv", 4), clean["hia"]["argv"][4] & 0xFFFFFFFF),
            (("hia", "argv", 1), 128),
            (("hia", "argv", 3), 4096),
            (("hia", "argv", 5), 8992),
            (("hia", "value"), True),
            (("hia", "value"), 1.0),
            (("hia", "value"), 4294967297),
            (("hia", "library_before", "subject_source_git_blob"), ORIGINAL_BLOB),
            (("hia", "library_after", "text_label"), "different-loaded-text"),
        )
        for path, value in changes:
            row = deepcopy(clean)
            assign(row, path, value)
            with self.subTest(path=path, value_type=type(value).__name__):
                self.reject(spec, row)

    def test_exact_row_and_capture_schema_excludes_leaf_permission_records(self):
        spec = spec_fixture(self.case("poll-empty-full64-alias-ignored-pointer-arena-4192"))
        for path in ((), ("hia",), ("hia", "before"),
                     ("hia", "before", "roots", 0),
                     ("hia", "before", "roots", 0, "description"),
                     ("hia", "before", "views", 0)):
            for mode in ("extra", "missing"):
                row = record_fixture(spec)
                target = row
                for key in path:
                    target = target[key]
                if mode == "extra":
                    target["permission_events"] = []
                else:
                    target.pop(next(iter(target)))
                with self.subTest(path=path, mode=mode):
                    self.reject(spec, row)

    def test_ordinary_all_mutable_mapping_and_view_metadata_are_required(self):
        spec = spec_fixture(self.case("poll-single-last-record-arena-33288"))
        changes = (
            (("allocation_index",), 0),
            (("protected",), True), (("protected",), 0),
            (("raw",), True),
            (("roots", 0, "role"), 1),
            (("roots", 1, "description", "length"), 4096),
            (("roots", 0, "description", "offset"), 63),
            (("roots", 0, "description", "base"), 0),
            (("roots", 0, "description", "body_address"), BASES[0]),
            (("roots", 1, "description", "bytes"), True),
            (("roots", 0, "description", "readonly_mapping"), True),
            (("roots", 2, "description", "readonly_mapping"), True),
            (("roots", 1, "description", "protected"), True),
            (("roots", 2, "description", "exact_root_end_prot_none"), True),
            (("views", 0, "offset"), 1),
            (("views", 0, "length"), 128),
            (("views", 1, "root"), 0),
            (("views", 2, "address"), 0),
        )
        for path, value in changes:
            row = record_fixture(spec)
            assign(row["hia"]["before"], path, value)
            with self.subTest(path=path):
                self.reject(spec, row)

    def test_entire_physical_canaries_and_logical_owners_are_observed(self):
        spec = spec_fixture(self.case("poll-six-independent-records-arena-33264"))
        for phase, role, region in (
            ("before", 0, "prefix"), ("after", 0, "suffix"),
            ("before", 1, "suffix"), ("after", 1, "prefix"),
            ("before", 2, "prefix"), ("after", 2, "suffix"),
            ("after", 0, "reserved-request"),
            ("before", 1, "events"), ("after", 1, "revents"),
            ("after", 2, "opaque-inode-data"),
        ):
            row = record_fixture(spec)
            memory = row["hia"][phase]
            desc = memory["roots"][role]["description"]
            position = {
                "prefix": 0, "suffix": desc["bytes"] - 1,
                "reserved-request": desc["offset"] + 80,
                "events": desc["offset"] + 4,
                "revents": desc["offset"] + 22,
                "opaque-inode-data": desc["offset"] + 784,
            }[region]
            original = bytes.fromhex(memory["roots"][role]["complete_hex"])[position]
            change_byte(memory, role, position, original ^ 1)
            with self.subTest(phase=phase, role=role, region=region):
                self.reject(spec, row)


    def test_complete_allocation_overlap_is_refused_even_with_disjoint_bodies(self):
        spec = spec_fixture(self.case("poll-single-last-record-arena-33288"))
        for mode in ("same-base", "one-canary-byte"):
            row = record_fixture(spec)
            memory = row["hia"]["before"]
            left = memory["roots"][0]["description"]
            right = memory["roots"][1]["description"]
            destination = left["base"] if mode == "same-base" else left["base"] + left["bytes"] - 1
            move_owner(memory, 1, destination - right["base"])
            if mode == "one-canary-byte":
                # The bodies are disjoint; one physical canary byte still aliases.
                self.assertLessEqual(left["body_address"] + left["length"],
                                     right["body_address"])
            with self.subTest(mode=mode):
                self.reject(spec, row, "physical owners overlap")

    def test_after_relocation_and_full_extent_overflow_are_rejected(self):
        spec = spec_fixture(self.case("poll-single-last-record-arena-33288"))
        row = record_fixture(spec)
        for role in range(3):
            move_owner(row["hia"]["after"], role, 0x100000000)
        self.reject(spec, row, "call moved/replaced owners")
        for role in range(3):
            row = record_fixture(spec)
            memory = row["hia"]["before"]
            description = memory["roots"][role]["description"]
            destination = U64 - description["bytes"] + 1
            move_owner(memory, role, destination - description["base"])
            with self.subTest(overflow_role=role):
                self.reject(spec, row, "actual owner length or address overflow")

    def test_missing_reordered_extra_or_noncanonical_captures_are_rejected(self):
        spec = spec_fixture(self.case("poll-single-last-record-arena-4192"))
        for phase in ("before", "after"):
            for kind in ("missing-owner", "extra-owner", "swapped-owners",
                         "missing-view", "extra-view", "swapped-views",
                         "truncated-complete", "uppercase-complete",
                         "whitespace-complete"):
                row = record_fixture(spec)
                memory = row["hia"][phase]
                if kind == "missing-owner":
                    memory["roots"].pop()
                elif kind == "extra-owner":
                    memory["roots"].append(deepcopy(memory["roots"][0]))
                elif kind == "swapped-owners":
                    memory["roots"][0], memory["roots"][1] = memory["roots"][1], memory["roots"][0]
                elif kind == "missing-view":
                    memory["views"].pop()
                elif kind == "extra-view":
                    memory["views"].append(deepcopy(memory["views"][0]))
                elif kind == "swapped-views":
                    memory["views"][0], memory["views"][1] = memory["views"][1], memory["views"][0]
                else:
                    encoded = memory["roots"][0]["complete_hex"]
                    if kind == "truncated-complete":
                        encoded = encoded[:-2]
                    elif kind == "uppercase-complete":
                        encoded = encoded.upper()
                    else:
                        encoded = encoded[:2] + " " + encoded[2:]
                    memory["roots"][0]["complete_hex"] = encoded
                with self.subTest(phase=phase, kind=kind):
                    self.reject(spec, row)

    def test_saved_claims_cannot_replace_the_independent_spec_or_binding(self):
        spec = spec_fixture(self.case("poll-single-last-record-arena-4192"))
        row = record_fixture(spec)
        # If the saved result lies, changing its saved expected value does not
        # change the independent fixture supplied by the driver to verify_row.
        row["hia"]["value"] = 0
        row["spec"]["case"]["expected_return_u64"] = 0
        self.reject(spec, row, "saved plan/index")
        row = record_fixture(spec)
        for phase in ("before", "after"):
            row["hia"]["library_" + phase] = binding_fixture(original=True)
        self.reject(spec, row, "sealed loaded text binding differs")
        # Neither supplied before bytes nor an explicit original-C claim is an
        # alternative authority for this literal-owner dispatcher comparison.
        row = record_fixture(spec)
        where = row["hia"]["before"]["roots"][2]["description"]["offset"] + 8992
        change_byte(row["hia"]["before"], 2, where, 0)
        self.reject(spec, row, "full owner bytes differ")
        row = record_fixture(spec)
        row["original_c"] = {"called": False, "return_u64": 1, "matched": True}
        self.reject(spec, row, "no fabricated model/C observation")


if __name__ == "__main__":
    unittest.main(verbosity=2)
