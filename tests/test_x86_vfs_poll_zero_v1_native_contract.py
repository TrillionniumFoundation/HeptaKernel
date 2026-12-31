# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic saved-record contracts for the poll0 native adapter.

SOURCE-ONLY PREPARATION: this author did not import or execute this file.
Every valid record below is synthetic; its addresses and library binding
are labels in a Python dictionary, not observations of a native process.
Expected returns and complete owners are independently hand specified.
No model, target, Buffers, Allocation, library loader, compiler, decoder,
subprocess, guest, AST or source VM constructs those expectations.

When explicitly run later, these tests call only Python record validators,
pure catalog constructors, and type-only ABI helpers. No native allocation
or FFI call is requested. A verifier's hia_calls=1 field describes one
synthetic input record and must never be counted as a new native call.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import x86_vfs_poll_zero_v1_native_adapter as adapter

ENTRY = "native_vfs_poll_zero_v1"
U64 = 18446744073709551615
EIO = 18446744073709551611
ENOSYS = 18446744073709551578
EFAULT = 18446744073709551602
SIGNATURE = {
    "entry": ENTRY,
    "parameters": ["readonly-void-pointer", "unsigned-u64",
                   "mutable-void-pointer", "unsigned-u64",
                   "readonly-void-pointer", "unsigned-u64"],
    "result": "unsigned-u64",
}
BINDING = {
    "fixture_kind": "synthetic-record-only-no-library-loaded",
    "fixture_generation": 17,
    "entry": ENTRY,
    "text_sha256": "ab" * 32,
}
BASES = (0x100000, 0x200000, 0x300000)
LENGTHS = (128, 4096, 8992)
PREFIXES = (3, 5, 7)
TAILS = (2, 3, 4)


def put(data, offset, value, width=8):
    """Only encode explicitly supplied integers; do not predict semantics."""
    data[offset:offset + width] = value.to_bytes(width, "little")


def request(*, number=7, pointer=0x600000, count=1, timeout=0):
    data = bytearray([0xD3] * 128)
    for at, value in ((0, number), (8, 0xD00D001122334455),
                      (16, 0xF00D001122334455), (24, pointer),
                      (32, count), (40, timeout)):
        put(data, at, value)
    return bytes(data)


def live_state():
    """Hand layout: FD0 -> OFD1 -> inode1, one readonly descriptor."""
    data = bytearray(8992)
    for at, value in ((0, 9), (8, 1), (16, 1), (256, 9),
                      (384, 17), (392, 1), (408, 1), (424, 1),
                      (768, 19), (776, 16)):
        put(data, at, value)
    return bytes(data)


def closed_state():
    """The same epochs and inode; caller explicitly retires the sole FD."""
    data = bytearray(live_state())
    data[8:24] = b"\0" * 16
    data[392:432] = b"\0" * 40
    return bytes(data)


def user_record(record_hex):
    record = bytes.fromhex(record_hex)
    if len(record) != 8:
        raise ValueError("manual fixture has one eight-byte record")
    return record + b"\xA7" * 4088


def hand_case(label, before, after, expected_return, *,
              lengths=LENGTHS, no_read=(), wrapped=True):
    """Package caller-supplied full bytes; no readiness computation."""
    prefixes, tails = (PREFIXES, TAILS) if wrapped else ((0, 0, 0), (0, 0, 0))
    roots, expected, views = [], [], []
    for role in range(3):
        prefix = bytes([0x61 + role]) * prefixes[role]
        tail = bytes([0x71 + role]) * tails[role]
        roots.append((prefix + before[role] + tail).hex())
        expected.append((prefix + after[role] + tail).hex())
        views.append({"root": role, "offset": prefixes[role], "length": lengths[role]})
    return {
        "label": label, "entry": ENTRY, "roots_hex": roots, "views": views,
        "lengths": list(lengths), "expected_return_u64": expected_return,
        "expected_roots_after_hex": expected,
        "expected_no_payload_read_views": list(no_read),
        "fixture_kind": "independent-hand-bytes-no-native-observation",
    }

def ready_case(*, wrapped=True):
    before = (request(), user_record("00000000ffff5aa5"), live_state())
    after = (before[0], user_record("00000000ffff4501"), before[2])
    return hand_case("synthetic-live-four-ready-bits", before, after, 1, wrapped=wrapped)


def closed_case(*, wrapped=True):
    before = (request(), user_record("0200000000005aa5"), bytes(8992))
    after = (before[0], user_record("0200000000002000"), before[2])
    return hand_case("synthetic-closed-fd-nval", before, after, 1, wrapped=wrapped)


def negative_case(*, wrapped=True):
    before = (request(), user_record("ffffffffffff5aa5"), bytes(8992))
    after = (before[0], user_record("ffffffffffff0000"), before[2])
    return hand_case("synthetic-negative-fd-zero", before, after, 0, wrapped=wrapped)


def refused_case(kind, *, wrapped=True):
    """Literal distinct gates with poison payloads that must stay unchanged."""
    choices = {
        "shape": (request(number=8, count=513, timeout=1), (127, 4096, 8992),
                  EIO, ("request", "user", "state")),
        "number": (request(number=8), LENGTHS, ENOSYS, ("user", "state")),
        "timeout": (request(timeout=1), LENGTHS, ENOSYS, ("user", "state")),
        "capacity": (request(count=513), LENGTHS, ENOSYS, ("user", "state")),
        "empty": (request(pointer=U64, count=4294967296, timeout=4294967296),
                  LENGTHS, 0, ("user", "state")),
        "span": (request(pointer=0x601000), LENGTHS, EFAULT, ("user", "state")),
        "owner": (request(), LENGTHS, EIO, ("user",)),
    }
    req, lengths, result, no_read = choices[kind]
    payloads = (req, b"\xE7" * 4096, b"\xF3" * 8992)
    return hand_case("synthetic-refused-" + kind, payloads, payloads, result,
                     lengths=lengths, no_read=no_read, wrapped=wrapped)


def raw_case(lengths=(U64, 4096, 8992)):
    return {
        "label": "synthetic-null-wrong-shape", "entry": ENTRY,
        "raw_pointers": [0, 0, 0], "lengths": list(lengths),
        "roots_hex": [], "views": [],
        "expected_return_u64": EIO, "expected_roots_after_hex": [],
        "no_payload_access": True,
        "fixture_kind": "synthetic-record-only-no-pointer-dereference",
    }


def spec_for(case, *, group="ordinary", variant="correct"):
    return {"group": group, "variant": variant, "case": deepcopy(case)}


def memory_fixture(case, roots, *, protected=False, raw=False, allocation_index=0):
    """Encode synthetic capture geometry, without allocating any memory."""
    result = {"allocation_index": allocation_index, "protected": protected,
              "raw": raw, "roots": [], "views": []}
    if raw:
        return result
    for role, encoded in enumerate(roots):
        body = bytes.fromhex(encoded)
        if protected:
            size = ((len(body) + 64 + 4095) // 4096) * 4096
            start = size - len(body)
            whole = bytes([0x91 + role]) * start + body
        else:
            start = 64 + (allocation_index * 3 + role * 5) % 16
            whole = (bytes([0x91 + role]) * start + body +
                     bytes([0xB1 + role]) * 64)
            size = len(whole)
        base = BASES[role]
        desc = {"base": base, "body_address": base + start,
                "offset": start, "length": len(body), "bytes": size,
                "protected": protected, "readonly_mapping": protected and role != 1,
                "exact_root_end_prot_none": protected}
        result["roots"].append({"role": role, "description": desc,
                                "complete_hex": whole.hex()})
        view = deepcopy(case["views"][role])
        view["address"] = desc["body_address"] + view["offset"]
        result["views"].append(view)
    return result


def permission_fixture(memory, actions):
    """Actions are explicit hand tuples (phase, role, protection)."""
    result = []
    for index, (phase, role, protection) in enumerate(actions):
        desc = memory["roots"][role]["description"]
        result.append({"index": index, "phase": phase, "root": role,
                       "address": desc["base"], "bytes": desc["bytes"],
                       "protection": protection, "return": 0})
    return result


def record_fixture(spec, *, index=0, allocation_index=0, protected=False,
                   before_roots=None, after_roots=None, value=None, actions=()):
    case = spec["case"]
    raw = spec["group"] == "raw-pointer"
    before_roots = case["roots_hex"] if before_roots is None else before_roots
    after_roots = case["expected_roots_after_hex"] if after_roots is None else after_roots
    before = memory_fixture(case, before_roots, protected=protected, raw=raw,
                            allocation_index=allocation_index)
    after = memory_fixture(case, after_roots, protected=protected, raw=raw,
                           allocation_index=allocation_index)
    argv = ([part for length in case["lengths"] for part in (0, length)] if raw else
            [part for view in before["views"] for part in (view["address"], view["length"])])
    return {
        "index": index, "spec": deepcopy(spec),
        "hia": {"called": True, "entry": ENTRY, "signature": deepcopy(SIGNATURE),
                "argv": argv, "before": before, "after": after,
                "value": case["expected_return_u64"] if value is None else value,
                "library_before": deepcopy(BINDING), "library_after": deepcopy(BINDING)},
        "permission_events": permission_fixture(before, actions),
        "comparison": "independent-hand-vectors-and-model", "original_c": None,
    }


def change_byte(memory, role, position, value):
    data = bytearray.fromhex(memory["roots"][role]["complete_hex"])
    data[position] = value
    memory["roots"][role]["complete_hex"] = data.hex()


def move_owner(memory, role, delta):
    desc = memory["roots"][role]["description"]
    desc["base"] += delta
    desc["body_address"] += delta
    memory["views"][role]["address"] += delta


class ContractBase(unittest.TestCase):
    def accepted(self, spec, row=None, **kwargs):
        row = record_fixture(spec, **{key: value for key, value in kwargs.items()
                                    if key in {"index", "allocation_index", "protected"}}) if row is None else row
        return adapter.verify_row(row, spec, kwargs.pop("index", row["index"]),
                                  deepcopy(BINDING), **kwargs)

    def rejected(self, row, spec, message=None, **kwargs):
        context = self.assertRaisesRegex(ValueError, message) if message else self.assertRaises(ValueError)
        with context:
            adapter.verify_row(row, spec, row["index"], deepcopy(BINDING), **kwargs)

class InterfaceContract(ContractBase):
    def test_frozen_source_identities(self):
        expected = (
            ("tests/x86_vfs_poll_zero_v1_native_adapter.py", 20936,
             "814fc57cf36f8459710ebc25f69ec5a33fd00977dd0cc4e2a7a50570238ccda6"),
            ("tests/x86_vfs_poll_zero_v1_cases.py", 33031,
             "fd567e1c64e6e3087fd554b36ecba92e28299e969aa86383a9bda74d5bc1deac"),
            ("tests/x86_vfs_poll_zero_v1_native_cases.py", 17221,
             "cde5d4029bec74b04d71ecc1c1b04fcd704a68f575d1ddf696358964ba3b9986"),
            ("src/x86_vfs_poll_zero_v1.hepta", 21085,
             "6345678a7c021d350c8d10f487fece603eb3d2196e47888cd224a5f8fceeb2b7"),
        )
        for name, size, digest in expected:
            with self.subTest(source=name):
                raw = (ROOT / name).read_bytes()
                self.assertEqual(len(raw), size)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)

    def test_exact_public_abi_metadata(self):
        self.assertEqual(adapter.signature(), SIGNATURE)
        self.assertEqual(adapter.hia_exports(),
                         {ENTRY: {"parameters": [6, 7, 6], "effects": 14}})
        changed = adapter.signature()
        changed["parameters"][0] = "mutable-void-pointer"
        self.assertEqual(adapter.signature(), SIGNATURE)

    def test_ctypes_declaration_uses_type_objects_only(self):
        # No ctypes object, pointer, library or callable is instantiated.
        parameters = [adapter.C.c_void_p, adapter.C.c_uint64] * 3
        function = SimpleNamespace(argtypes=parameters, restype=adapter.C.c_uint64)
        adapter.verify_function(function)
        for bad in (
            SimpleNamespace(argtypes=parameters[:-1], restype=adapter.C.c_uint64),
            SimpleNamespace(argtypes=tuple(parameters), restype=adapter.C.c_uint64),
            SimpleNamespace(argtypes=parameters, restype=adapter.C.c_int),
        ):
            with self.subTest(declaration=str(bad)):
                with self.assertRaises(ValueError):
                    adapter.verify_function(bad)

    def test_full_unsigned_return_without_truncation(self):
        for value in (0, 1, 4294967297, 9223372036854775808, EIO, U64):
            self.assertEqual(adapter.typed_return(value), value)
        for value in (True, False, -1, U64 + 1, 1.0, "1", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    adapter.typed_return(value)

    def test_exact_six_argument_words_and_offsets(self):
        case = ready_case()
        addresses = {0: 1048640, 1: 2097221, 2: 3145802}
        self.assertEqual(adapter.argument_words(case, addresses),
                         [1048643, 128, 2097226, 4096, 3145809, 8992])
        for bad in ({0: 0, 1: 2097221, 2: 3145802},
                    {0: U64, 1: 2097221, 2: 3145802},
                    {0: True, 1: 2097221, 2: 3145802},
                    {0: 1048640, 1: 2097221}):
            with self.subTest(addresses=bad):
                with self.assertRaises(ValueError):
                    adapter.argument_words(case, bad)
        aliased = deepcopy(case)
        aliased["views"][2]["root"] = 1
        with self.assertRaises(ValueError):
            adapter.argument_words(aliased, addresses)

    def test_raw_metadata_stays_full_width(self):
        for lengths in ((U64, 4096, 8992), (128, 1 << 63, 8992), (128, 4096, U64)):
            with self.subTest(lengths=lengths):
                case = raw_case(lengths)
                self.assertEqual(adapter.argument_words(case, {}, raw=True),
                                 [0, lengths[0], 0, lengths[1], 0, lengths[2]])
        valid_shape = raw_case(LENGTHS)
        with self.assertRaisesRegex(ValueError, "no promised result"):
            adapter.argument_words(valid_shape, {}, raw=True)
        nonnull = raw_case()
        nonnull["raw_pointers"][1] = 1
        with self.assertRaisesRegex(ValueError, "must be NULL"):
            adapter.argument_words(nonnull, {}, raw=True)

    def test_caller_updates_are_explicit_bounded_assignments(self):
        before = ["001122", "334455", "667788"]
        updates = [{"root": 0, "offset": 1, "data_hex": "aabb"},
                   {"root": 2, "offset": 3, "data_hex": ""}]
        self.assertEqual(adapter.updated_roots(before, updates),
                         ["00aabb", "334455", "667788"])
        self.assertEqual(before, ["001122", "334455", "667788"])
        for change in (
            {"root": True, "offset": 0, "data_hex": ""},
            {"root": 3, "offset": 0, "data_hex": ""},
            {"root": 1, "offset": -1, "data_hex": ""},
            {"root": 1, "offset": 3, "data_hex": "00"},
            {"root": 1, "offset": 4, "data_hex": ""},
            {"root": 1, "offset": 0, "data_hex": "AA"},
            {"root": 1, "offset": 0, "data_hex": "0"},
            {"root": 1, "offset": 0, "data_hex": "", "implicit": True},
        ):
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    adapter.updated_roots(before, [change])

    def test_all_three_positive_protection_declarations_use_adapter_key(self):
        # Regression for the r1 noaccess_payload_views/adapter schema mismatch.
        rows = adapter.controls.protected_positive_cases()
        self.assertEqual(len(rows), 3)
        self.assertEqual([r["expected_return_u64"] for r in rows], [1, 512, 0])
        for row in rows:
            with self.subTest(label=row["label"]):
                declaration = row["protection_contract"]
                self.assertEqual(declaration["views_with_inaccessible_payload"], [])
                self.assertNotIn("noaccess_payload_views", declaration)
                self.assertEqual(row["expected_no_payload_read_views"], [])
                self.assertIs(declaration["capture_offsets_zero"], True)
                self.assertIs(declaration["capture_tails_zero"], True)
                self.assertIs(declaration["guard_immediately_after_each_capture"], True)
                self.assertIs(declaration["request_and_state_physically_readonly"], True)
                self.assertIs(declaration["user_physically_readwrite"], True)
                self.assertIs(declaration["expected_only"], True)
                self.assertIs(declaration["executed"], False)
                self.assertEqual(row["views"],
                                 [{"root": i, "offset": 0, "length": n}
                                  for i, n in enumerate((128, 4096, 8992))])
                self.assertEqual([len(bytes.fromhex(x)) for x in row["roots_hex"]],
                                 [128, 4096, 8992])
                self.assertEqual(row["expected_roots_after_hex"][0], row["roots_hex"][0])
                self.assertEqual(row["expected_roots_after_hex"][2], row["roots_hex"][2])
                memory = memory_fixture(row, row["roots_hex"], protected=True)
                adapter.verify_permissions([], spec_for(row, group="protected"),
                                           memory, protected=True)

class HandObservationContract(ContractBase):
    def test_hand_ready_closed_and_negative_records(self):
        for case, result in ((ready_case(), 1), (closed_case(), 1), (negative_case(), 0)):
            with self.subTest(label=case["label"]):
                spec = spec_for(case)
                observed = self.accepted(spec)
                self.assertEqual(observed, {
                    "group": "ordinary", "variant": "correct", "hia_calls": 1,
                    "original_c_calls": 0, "correct_semantics_matched": True,
                    "logical_after_roots_hex": case["expected_roots_after_hex"],
                    "permission_calls": 0, "full_return_u64": result,
                })
                self.assertEqual(case["roots_hex"][0], case["expected_roots_after_hex"][0])
                self.assertEqual(case["roots_hex"][2], case["expected_roots_after_hex"][2])

    def test_literal_gate_returns_and_complete_unchanged_owners(self):
        for kind, result in (("shape", EIO), ("number", ENOSYS), ("timeout", ENOSYS),
                             ("capacity", ENOSYS), ("empty", 0),
                             ("span", EFAULT), ("owner", EIO)):
            with self.subTest(gate=kind):
                case = refused_case(kind)
                self.assertEqual(case["roots_hex"], case["expected_roots_after_hex"])
                out = self.accepted(spec_for(case))
                self.assertEqual(out["full_return_u64"], result)
                self.assertEqual(out["logical_after_roots_hex"], case["roots_hex"])

    def test_actual_before_must_match_hand_fixture_before_model_is_called(self):
        spec = spec_for(ready_case())
        altered = list(spec["case"]["roots_hex"])
        altered[0] = "00" + altered[0][2:]
        with patch.object(adapter.catalog, "model",
                          side_effect=AssertionError("model must not run before this gate")) as model:
            with self.assertRaisesRegex(ValueError, "actual before-owner"):
                adapter.outcomes(spec, altered)
            model.assert_not_called()

    def test_hand_return_and_full_owner_must_agree_with_model(self):
        for which in ("return", "owner", "boolean-return"):
            spec = spec_for(ready_case())
            if which == "return":
                spec["case"]["expected_return_u64"] = 0
            elif which == "boolean-return":
                spec["case"]["expected_return_u64"] = True
            else:
                expected = spec["case"]["expected_roots_after_hex"]
                expected[2] = "00" + expected[2][2:]  # Outside the state view.
            with self.subTest(drift=which):
                with self.assertRaisesRegex(ValueError, "hand expectations and model disagree"):
                    adapter.outcomes(spec, spec["case"]["roots_hex"])

    def test_corrupted_model_prediction_cannot_override_hand_expectation(self):
        spec = spec_for(ready_case())
        wrong = {"return_u64": 0, "roots_after_hex": list(spec["case"]["roots_hex"])}
        with patch.object(adapter.catalog, "model", return_value=wrong):
            with self.assertRaisesRegex(ValueError, "hand expectations and model disagree"):
                adapter.outcomes(spec, spec["case"]["roots_hex"])

    def test_full_width_errno_is_not_signed_or_low32(self):
        spec = spec_for(refused_case("shape"))
        self.assertEqual(self.accepted(spec)["full_return_u64"], EIO)
        for value in (-5, 4294967291, EIO + (1 << 64), True):
            row = record_fixture(spec, value=value)
            with self.subTest(value=value):
                self.rejected(row, spec)

    def test_wrong_full_u64_control_is_distinguished_without_truncation(self):
        spec = spec_for(ready_case(), group="incorrect",
                        variant="synthetic-wrong-full-u64-counter")
        wanted = {"return_u64": 4294967297,
                  "roots_after_hex": list(spec["case"]["expected_roots_after_hex"])}
        # Stub only the wrong-control provider; correct bytes/return above are
        # manual and the real correct model is checked against them.
        with patch.object(adapter.controls, "incorrect_outcome", return_value=wanted):
            row = record_fixture(spec, value=4294967297)
            result = self.accepted(spec, row)
            self.assertEqual(result["full_return_u64"], 4294967297)
            self.assertIs(result["correct_semantics_matched"], False)
            row["hia"]["value"] = 1
            self.rejected(row, spec, "complete u64 return differs")

    def test_wrong_owner_can_differ_even_when_return_matches(self):
        spec = spec_for(ready_case(), group="incorrect",
                        variant="synthetic-wrong-revents-writer")
        wrong_roots = list(spec["case"]["expected_roots_after_hex"])
        user = bytearray.fromhex(wrong_roots[1])
        user[11:13] = b"\x45\x45"  # prefix5 + record revents6.
        wrong_roots[1] = user.hex()
        wanted = {"return_u64": 1, "roots_after_hex": wrong_roots}
        with patch.object(adapter.controls, "incorrect_outcome", return_value=wanted):
            row = record_fixture(spec, after_roots=wrong_roots, value=1)
            result = self.accepted(spec, row)
            self.assertIs(result["correct_semantics_matched"], False)
            self.assertEqual(result["full_return_u64"], 1)
            self.assertEqual(result["logical_after_roots_hex"][1][22:26], "4545")
            correct_bytes = record_fixture(spec, value=1)
            self.rejected(correct_bytes, spec, "incorrect owner bytes")

    def test_wrong_control_must_have_distinguishing_full_outcome(self):
        spec = spec_for(ready_case(), group="incorrect", variant="synthetic-no-difference")
        same_as_correct = {"return_u64": 1,
                           "roots_after_hex": list(spec["case"]["expected_roots_after_hex"])}
        with patch.object(adapter.controls, "incorrect_outcome", return_value=same_as_correct):
            with self.assertRaisesRegex(ValueError, "lacks a distinguishing witness"):
                adapter.outcomes(spec, spec["case"]["roots_hex"])

def assign_path(row, path, value):
    node = row
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value


class SavedRecordTamperContract(ContractBase):
    def test_scalar_schema_abi_binding_and_geometry_tampering_is_refused(self):
        spec = spec_for(ready_case())
        changes = (
            (("index",), False),
            (("spec", "group"), "protected"),
            (("comparison",), "model-only"),
            (("original_c",), {}),
            (("hia", "called"), 1),
            (("hia", "entry"), "native_vfs_poll_zero_alias"),
            (("hia", "signature", "parameters", 0), "mutable-void-pointer"),
            (("hia", "signature", "parameters", 1), "unsigned-u32"),
            (("hia", "signature", "result"), "signed-i32"),
            (("hia", "argv", 0), 1048644),
            (("hia", "argv", 1), 127),
            (("hia", "value"), False),
            (("hia", "library_before", "fixture_generation"), 18),
            (("hia", "library_after", "fixture_generation"), 18),
            (("hia", "before", "allocation_index"), 1),
            (("hia", "after", "allocation_index"), 1),
            (("hia", "before", "protected"), 1),
            (("hia", "before", "raw"), True),
            (("hia", "before", "roots", 0, "role"), 1),
            (("hia", "before", "roots", 0, "description", "base"), 0),
            (("hia", "before", "roots", 0, "description", "offset"), 63),
            (("hia", "before", "roots", 0, "description", "body_address"), 1048641),
            (("hia", "before", "roots", 0, "description", "bytes"), True),
            (("hia", "before", "roots", 0, "description", "length"), 134),
            (("hia", "before", "roots", 0, "description", "readonly_mapping"), True),
            (("hia", "before", "roots", 0, "description", "exact_root_end_prot_none"), True),
            (("hia", "before", "views", 0, "offset"), 4),
            (("hia", "before", "views", 0, "address"), 0),
            (("hia", "before", "views", 1, "root"), 0),
        )
        for path, value in changes:
            with self.subTest(path=path, value=value):
                row = record_fixture(spec)
                assign_path(row, path, value)
                self.rejected(row, spec)

    def test_top_level_and_nested_records_must_have_exact_field_sets(self):
        spec = spec_for(ready_case())
        for path in ((), ("hia",), ("hia", "before"),
                     ("hia", "before", "roots", 0),
                     ("hia", "before", "roots", 0, "description"),
                     ("hia", "before", "views", 0)):
            for mode in ("extra", "missing"):
                with self.subTest(path=path, mode=mode):
                    row = record_fixture(spec)
                    target = row
                    for key in path:
                        target = target[key]
                    if mode == "extra":
                        target["unrecorded_claim"] = True
                    else:
                        target.pop(next(iter(target)))
                    with self.assertRaises(ValueError):
                        adapter.verify_row(row, spec, 0, deepcopy(BINDING))

    def test_capture_count_and_order_are_complete(self):
        spec = spec_for(ready_case())
        for what in ("root", "view", "order", "extra-root"):
            row = record_fixture(spec)
            memory = row["hia"]["before"]
            if what == "root":
                memory["roots"].pop()
            elif what == "view":
                memory["views"].pop()
            elif what == "order":
                memory["roots"][0], memory["roots"][1] = memory["roots"][1], memory["roots"][0]
            else:
                memory["roots"].append(deepcopy(memory["roots"][0]))
            with self.subTest(what=what):
                self.rejected(row, spec)

    def test_every_complete_owner_region_is_checked(self):
        spec = spec_for(ready_case())
        changes = (
            ("before", 0, "logical-prefix"),
            ("after", 0, "payload"),
            ("after", 2, "opaque-state"),
            ("after", 1, "fd"),
            ("after", 1, "events"),
            ("after", 1, "revents"),
            ("after", 1, "logical-prefix"),
            ("after", 1, "logical-tail"),
            ("before", 0, "outer-prefix"),
            ("after", 1, "outer-tail"),
        )
        for phase, role, region in changes:
            row = record_fixture(spec)
            memory = row["hia"][phase]
            desc = memory["roots"][role]["description"]
            start = desc["offset"]
            view_start = start + spec["case"]["views"][role]["offset"]
            position = {
                "logical-prefix": start,
                "payload": view_start + 48,
                "opaque-state": view_start + 784,
                "fd": view_start,
                "events": view_start + 4,
                "revents": view_start + 6,
                "logical-tail": start + desc["length"] - 1,
                "outer-prefix": 0,
                "outer-tail": desc["bytes"] - 1,
            }[region]
            old = bytes.fromhex(memory["roots"][role]["complete_hex"])[position]
            change_byte(memory, role, position, old ^ 1)
            with self.subTest(phase=phase, role=role, region=region):
                self.rejected(row, spec)

    def test_noncanonical_or_truncated_complete_hex_is_refused(self):
        spec = spec_for(ready_case())
        original = record_fixture(spec)["hia"]["before"]["roots"][0]["complete_hex"]
        for value in (original.upper(), original + " ", original[:-2], original[2:], "0", None):
            row = record_fixture(spec)
            row["hia"]["before"]["roots"][0]["complete_hex"] = value
            with self.subTest(value_kind=type(value).__name__, length=len(value) if isinstance(value, str) else None):
                self.rejected(row, spec)

    def test_overlap_and_moved_captures_are_refused(self):
        spec = spec_for(ready_case())
        overlapping = record_fixture(spec)
        move_owner(overlapping["hia"]["before"], 1, -0x100000)
        self.rejected(overlapping, spec, "overlap")
        moved = record_fixture(spec)
        move_owner(moved["hia"]["after"], 2, 0x10000)
        self.rejected(moved, spec, "replaced or moved")

    def test_allocation_identity_is_separate_from_observation_index(self):
        spec = spec_for(ready_case())
        row = record_fixture(spec, index=17, allocation_index=0)
        self.assertEqual(self.accepted(spec, row, allocation_index=0)["full_return_u64"], 1)
        self.rejected(row, spec, "memory scope")

class ProtectedAndRawContract(ContractBase):
    def test_exact_positive_guard_geometry_and_readonly_roles(self):
        spec = spec_for(ready_case(wrapped=False), group="protected")
        row = record_fixture(spec, protected=True)
        descriptions = [r["description"] for r in row["hia"]["before"]["roots"]]
        self.assertEqual([d["bytes"] for d in descriptions], [4096, 8192, 12288])
        self.assertEqual([d["offset"] for d in descriptions], [3968, 4096, 3296])
        self.assertEqual([d["readonly_mapping"] for d in descriptions], [True, False, True])
        self.assertTrue(all(d["exact_root_end_prot_none"] is True for d in descriptions))
        self.assertEqual(self.accepted(spec, row, protected=True)["permission_calls"], 0)

    def test_empty_count_denies_user_and_state_then_restores_reverse_order(self):
        spec = spec_for(refused_case("empty", wrapped=False), group="protected")
        actions = (("deny", 1, 0), ("deny", 2, 0),
                   ("restore", 2, 1), ("restore", 1, 3))
        row = record_fixture(spec, protected=True, actions=actions)
        self.assertEqual([(e["phase"], e["root"], e["protection"]) for e in row["permission_events"]],
                         list(actions))
        result = self.accepted(spec, row, protected=True)
        self.assertEqual(result["permission_calls"], 4)
        self.assertEqual(result["full_return_u64"], 0)
        self.assertEqual(result["logical_after_roots_hex"], spec["case"]["roots_hex"])

    def test_shape_gate_denies_all_payloads(self):
        spec = spec_for(refused_case("shape", wrapped=False), group="protected")
        actions = (("deny", 0, 0), ("deny", 1, 0), ("deny", 2, 0),
                   ("restore", 2, 1), ("restore", 1, 3), ("restore", 0, 1))
        row = record_fixture(spec, protected=True, actions=actions)
        result = self.accepted(spec, row, protected=True)
        self.assertEqual(result["permission_calls"], 6)
        self.assertEqual(result["full_return_u64"], EIO)

    def test_permission_event_scope_order_mask_and_success_are_exact(self):
        spec = spec_for(refused_case("empty", wrapped=False), group="protected")
        actions = (("deny", 1, 0), ("deny", 2, 0),
                   ("restore", 2, 1), ("restore", 1, 3))
        for change in ("missing", "extra", "order", "index", "root", "address",
                       "bytes", "deny-mask", "restore-mask", "failure", "boolean-success"):
            row = record_fixture(spec, protected=True, actions=actions)
            events = row["permission_events"]
            if change == "missing":
                events.pop()
            elif change == "extra":
                events.append(deepcopy(events[-1]))
            elif change == "order":
                events[2], events[3] = events[3], events[2]
            else:
                edits = {
                    "index": (0, "index", 1), "root": (0, "root", 0),
                    "address": (0, "address", BASES[1] + 4096),
                    "bytes": (0, "bytes", 4096), "deny-mask": (0, "protection", 1),
                    "restore-mask": (2, "protection", 3), "failure": (0, "return", -1),
                    "boolean-success": (0, "return", False),
                }
                index, key, value = edits[change]
                events[index][key] = value
            with self.subTest(change=change):
                self.rejected(row, spec, "mprotect", protected=True)

    def test_guarded_owner_flags_alignment_canaries_and_guard_overlap(self):
        spec = spec_for(ready_case(wrapped=False), group="protected")
        for change in ("request-writable", "state-writable", "user-readonly",
                       "guard-missing", "misaligned-base", "prefix", "guard-overlap"):
            row = record_fixture(spec, protected=True)
            memory = row["hia"]["before"]
            if change == "request-writable":
                memory["roots"][0]["description"]["readonly_mapping"] = False
            elif change == "state-writable":
                memory["roots"][2]["description"]["readonly_mapping"] = False
            elif change == "user-readonly":
                memory["roots"][1]["description"]["readonly_mapping"] = True
            elif change == "guard-missing":
                memory["roots"][2]["description"]["exact_root_end_prot_none"] = False
            elif change == "misaligned-base":
                move_owner(memory, 2, 1)
            elif change == "prefix":
                change_byte(memory, 0, 0, 0)
            else:
                # Payloads do not overlap; state left guard overlaps user right guard.
                user = memory["roots"][1]["description"]
                state = memory["roots"][2]["description"]
                new_base = user["base"] + user["bytes"] + 4096
                move_owner(memory, 2, new_base - state["base"])
            with self.subTest(change=change):
                self.rejected(row, spec, protected=True)

    def test_ordinary_and_raw_rows_cannot_invent_permission_events(self):
        for protected, spec in ((False, spec_for(ready_case())),
                                (True, spec_for(raw_case(), group="raw-pointer"))):
            row = record_fixture(spec, protected=protected)
            row["permission_events"] = [{"index": 0, "phase": "deny", "root": 0,
                                          "address": BASES[0], "bytes": 4096,
                                          "protection": 0, "return": 0}]
            with self.subTest(group=spec["group"]):
                self.rejected(row, spec, "mprotect", protected=protected)

    def test_raw_null_wrong_shapes_have_no_owner_capture_and_full_lengths(self):
        for lengths in ((U64, 4096, 8992), (128, 1 << 63, 8992), (128, 4096, 0)):
            spec = spec_for(raw_case(lengths), group="raw-pointer")
            row = record_fixture(spec, protected=True)
            with self.subTest(lengths=lengths):
                result = self.accepted(spec, row, protected=True)
                self.assertEqual(result["full_return_u64"], EIO)
                self.assertEqual(result["logical_after_roots_hex"], [])
                self.assertEqual(result["permission_calls"], 0)
                self.assertEqual(row["hia"]["before"]["roots"], [])
                self.assertEqual(row["hia"]["after"]["views"], [])
                self.assertEqual(row["hia"]["argv"],
                                 [0, lengths[0], 0, lengths[1], 0, lengths[2]])

    def test_raw_rows_cannot_claim_valid_shape_owners_nonnull_or_low32_metadata(self):
        spec = spec_for(raw_case(), group="raw-pointer")
        self.rejected(record_fixture(spec), spec, "outside protected child")
        for change in ("root", "view", "nonnull-argv", "low32-length", "signed-return"):
            row = record_fixture(spec, protected=True)
            if change == "root":
                row["hia"]["before"]["roots"] = [{"synthetic_fake_owner": True}]
            elif change == "view":
                row["hia"]["after"]["views"] = [{"root": 0, "address": 0}]
            elif change == "nonnull-argv":
                row["hia"]["argv"][0] = 1
            elif change == "low32-length":
                row["hia"]["argv"][1] = 4294967295
            else:
                row["hia"]["value"] = -5
            with self.subTest(change=change):
                self.rejected(row, spec, protected=True)
        exact = spec_for(raw_case(LENGTHS), group="raw-pointer")
        with self.assertRaisesRegex(ValueError, "no promised result"):
            self.accepted(exact, record_fixture(exact, protected=True), protected=True)

def retained_pair(*, close_descriptor=True):
    first_case = ready_case()
    first_case["caller_updates"] = []
    first = spec_for(first_case, group="retained")
    first.update(session="synthetic-fd-history", step=0, steps=2)
    if close_descriptor:
        before = (request(), user_record("00000000ffff4501"), closed_state())
        after = (before[0], user_record("00000000ffff2000"), before[2])
        second_case = hand_case("synthetic-caller-closed-fd0", before, after, 1)
        # Offsets are in complete logical state owner: prefix7 + field8/392.
        second_case["caller_updates"] = [
            {"root": 2, "offset": 15, "data_hex": "00" * 16},
            {"root": 2, "offset": 399, "data_hex": "00" * 40},
        ]
    else:
        before = (request(), user_record("00000000ffff4501"), live_state())
        second_case = hand_case("synthetic-repeat-without-reset", before, before, 1)
        second_case["caller_updates"] = []
    second = spec_for(second_case, group="retained")
    second.update(session="synthetic-fd-history", step=1, steps=2)
    return (first, record_fixture(first, index=0, allocation_index=0),
            second, record_fixture(second, index=1, allocation_index=0))


class RetainedRecordContract(ContractBase):
    def test_retained_history_uses_prior_actual_after_plus_explicit_assignments(self):
        first, row0, second, row1 = retained_pair()
        self.assertEqual(self.accepted(first, row0)["full_return_u64"], 1)
        transition = adapter.verify_retained_transition(row0, row1)
        self.assertEqual(transition, {"transition": True, "caller_assignments": 2})
        # Expected complete before roots were independently packed above.
        self.assertEqual(adapter.updated_roots(first["case"]["expected_roots_after_hex"],
                                              second["case"]["caller_updates"]),
                         second["case"]["roots_hex"])
        result = self.accepted(second, row1, allocation_index=0,
                               before_roots=second["case"]["roots_hex"])
        self.assertEqual(result["full_return_u64"], 1)
        self.assertEqual(result["logical_after_roots_hex"],
                         second["case"]["expected_roots_after_hex"])
        self.assertEqual(result["logical_after_roots_hex"][1][22:26], "2000")

    def test_retained_repeat_keeps_prior_revents_without_fixture_reset(self):
        first, row0, second, row1 = retained_pair(close_descriptor=False)
        self.assertEqual(first["case"]["expected_roots_after_hex"], second["case"]["roots_hex"])
        self.assertEqual(adapter.verify_retained_transition(row0, row1),
                         {"transition": True, "caller_assignments": 0})
        self.assertEqual(self.accepted(second, row1, allocation_index=0,
                                       before_roots=second["case"]["roots_hex"])["full_return_u64"], 1)

    def test_retained_session_step_and_library_identity_are_exact(self):
        for change in ("group", "session", "step", "boolean-step", "steps", "library"):
            _, row0, _, row1 = retained_pair()
            if change == "group":
                row1["spec"]["group"] = "ordinary"
            elif change == "session":
                row1["spec"]["session"] = "different-history"
            elif change == "step":
                row1["spec"]["step"] = 2
            elif change == "boolean-step":
                row1["spec"]["step"] = True
            elif change == "steps":
                row1["spec"]["steps"] = 3
            else:
                row1["hia"]["library_before"]["fixture_generation"] = 18
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    adapter.verify_retained_transition(row0, row1)

    def test_retained_prior_actual_bytes_cannot_be_replaced_by_hand_owner(self):
        _, row0, _, row1 = retained_pair()
        old_state = row0["hia"]["after"]["roots"][2]["description"]
        # This byte is outside either caller assignment and must propagate.
        position = old_state["offset"] + 7 + 784
        change_byte(row0["hia"]["after"], 2, position, 0xA1)
        with self.assertRaisesRegex(ValueError, "overwritten by a fixture/model"):
            adapter.verify_retained_transition(row0, row1)

    def test_retained_input_cannot_be_reset_to_initial_fixture(self):
        first, row0, _, row1 = retained_pair()
        memory = row1["hia"]["before"]
        desc = memory["roots"][1]["description"]
        whole = bytearray.fromhex(memory["roots"][1]["complete_hex"])
        whole[desc["offset"]:desc["offset"] + desc["length"]] = bytes.fromhex(first["case"]["roots_hex"][1])
        memory["roots"][1]["complete_hex"] = whole.hex()
        with self.assertRaisesRegex(ValueError, "overwritten by a fixture/model"):
            adapter.verify_retained_transition(row0, row1)

    def test_retained_owners_cannot_move_or_receive_unrecorded_assignment(self):
        for change in ("move", "unrecorded", "short-assignment", "out-of-owner", "extra-field"):
            _, row0, _, row1 = retained_pair()
            if change == "move":
                move_owner(row1["hia"]["before"], 2, 0x10000)
            elif change == "unrecorded":
                desc = row1["hia"]["before"]["roots"][0]["description"]
                change_byte(row1["hia"]["before"], 0, desc["offset"], 0)
            elif change == "short-assignment":
                row1["spec"]["case"]["caller_updates"][0]["data_hex"] = "00" * 8
            elif change == "out-of-owner":
                row1["spec"]["case"]["caller_updates"][0]["offset"] = 99999
            else:
                row1["spec"]["case"]["caller_updates"][0]["hidden_reset"] = True
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    adapter.verify_retained_transition(row0, row1)

    def test_retained_before_roots_still_obey_fixed_hand_gate(self):
        _, _, second, row1 = retained_pair()
        altered = list(second["case"]["roots_hex"])
        altered[0] = "00" + altered[0][2:]
        with self.assertRaisesRegex(ValueError, "actual before-owner"):
            self.accepted(second, row1, allocation_index=0, before_roots=altered)


if __name__ == "__main__":
    unittest.main(verbosity=2)
