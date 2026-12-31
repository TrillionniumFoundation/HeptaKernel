# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic ppoll native-record contracts with independent hand bytes.

SOURCE ONLY preparation: this author did not import, parse or execute this
file. Addresses and bindings are dictionary labels, never native observations.
Expected data below comes from hand fields/byte assignments, not from model(),
outcomes(), a target or an original-C oracle. The adapter may consult its pure
model while validating a supplied record; that model never creates a fixture.

Future explicit test execution seals allocation, loader and process entrypoints.
No Buffers, Allocation, target, compiler, decoder or guest is requested. A
validator's hia_calls=1 describes a synthetic record and is not a new HIA call.
The qualified poll0 contract d2661ff55c2a65e40ae5f7a8c6cd683b95c0fd1f is only
framework provenance; it is neither imported nor run by this new suite.
"""

from __future__ import annotations
from contextlib import ExitStack
from copy import deepcopy
import ctypes as C
import hashlib
import mmap
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))


def forbidden_native_action(*args, **kwargs):
    raise AssertionError("synthetic ppoll contract attempted a native action")


def native_guards(stack):
    targets = ((C, "CDLL"), (C, "PyDLL"), (C, "_dlopen"),
               (C.cdll, "LoadLibrary"), (C.pydll, "LoadLibrary"),
               (C, "create_string_buffer"), (C, "memmove"), (C, "string_at"),
               (mmap, "mmap"), (subprocess, "Popen"))
    return [stack.enter_context(patch.object(owner, name,
                                             side_effect=forbidden_native_action))
            for owner, name in targets]


with ExitStack() as _import_scope:
    _import_spies = native_guards(_import_scope)
    import x86_vfs_ppoll_zero_v1_native_adapter as adapter
    for _spy in _import_spies:
        if _spy.call_count:
            raise AssertionError("ppoll module import attempted native activity")
del _import_scope, _import_spies, _spy

ENTRY = "native_vfs_ppoll_zero_v1"
U64 = 18446744073709551615
EIO = 18446744073709551611
ENOSYS = 18446744073709551578
EFAULT = 18446744073709551602
EINVAL = 18446744073709551594
BASE = 0x600000
LENGTHS = (128, 4096, 8992)
BASES = (0x123400000000, 0x123500000000, 0x123600000000)
SIGNATURE = {
    "entry": ENTRY,
    "parameters": ["readonly-void-pointer", "unsigned-u64",
                   "mutable-void-pointer", "unsigned-u64",
                   "readonly-void-pointer", "unsigned-u64"],
    "result": "unsigned-u64",
}
BINDING = {"fixture_kind": "synthetic-no-native-library",
           "entry": ENTRY, "generation": 31, "text_sha256": "ad" * 32}


def put(data, at, value, width=8):
    """Encode a supplied unsigned hand value; do not infer a result."""
    data[at:at + width] = value.to_bytes(width, "little")


def request(*, number=271, pointer=BASE, count=1, tsp=BASE + 4000,
            sigmask=0, sigsetsize=8):
    data = bytearray([0xD3] * 128)
    for at, value in ((0, number), (8, 0xD00D001122334455),
                      (16, 0xF00D001122334455), (24, pointer), (32, count),
                      (40, tsp), (48, sigsetsize), (56, 0xABCD123400000007),
                      (64, sigmask)):
        put(data, at, value)
    return bytes(data)


def live_state():
    """Hand FD0 -> OFD1 -> inode1, one readonly descriptor, no hidden model."""
    data = bytearray(8992)
    for at, value in ((0, 9), (8, 1), (16, 1), (256, 9),
                      (384, 17), (392, 1), (408, 1), (424, 1),
                      (768, 19), (776, 16)):
        put(data, at, value)
    return bytes(data)


def user_image(records_hex="", *, array_at=0, time_at=4000, sec=0, ns=0):
    data = bytearray([0xA7] * 4096)
    records = bytes.fromhex(records_hex)
    if not 0 <= array_at <= array_at + len(records) <= 4096:
        raise ValueError("manual array extent")
    data[array_at:array_at + len(records)] = records
    if not 0 <= time_at <= 4080:
        raise ValueError("manual timespec extent")
    put(data, time_at, sec)
    put(data, time_at + 8, ns)
    return bytes(data)


def hand_case(label, before, after, value, *, lengths=LENGTHS,
              no_read=(), wrapped=True):
    prefixes = (3, 5, 7) if wrapped else (0, 0, 0)
    tails = (2, 3, 4) if wrapped else (0, 0, 0)
    roots, expected, views = [], [], []
    for role in range(3):
        first = bytes([0x61 + role]) * prefixes[role]
        last = bytes([0x71 + role]) * tails[role]
        roots.append((first + bytes(before[role]) + last).hex())
        expected.append((first + bytes(after[role]) + last).hex())
        views.append({"root": role, "offset": prefixes[role], "length": lengths[role]})
    return {"label": label, "entry": ENTRY, "roots_hex": roots, "views": views,
            "lengths": list(lengths), "expected_return_u64": value,
            "expected_roots_after_hex": expected,
            "expected_no_payload_read_views": list(no_read),
            "fixture_kind": "independent-hand-bytes-no-native-observation"}


def ready_case(*, wrapped=True, count=1, size=8):
    req = request(count=count, sigsetsize=size)
    before = (req, user_image("00000000ffff5aa5"), live_state())
    after = (req, user_image("00000000ffff4501"), before[2])
    return hand_case("manual-ready-mask", before, after, 1, wrapped=wrapped)


def closed_case(*, wrapped=True):
    before = (request(), user_image("0200000000005aa5"), bytes(8992))
    after = (before[0], user_image("0200000000002000"), before[2])
    return hand_case("manual-closed-nval", before, after, 1, wrapped=wrapped)


def negative_case(*, wrapped=True):
    before = (request(), user_image("ffffffffffff5aa5"), bytes(8992))
    after = (before[0], user_image("ffffffffffff0000"), before[2])
    return hand_case("manual-negative-zero", before, after, 0, wrapped=wrapped)


def overlap_case(*, wrapped=True):
    initial = user_image("00000000010000000000000000000000000000000000cdab",
                         time_at=6)
    changed = bytearray(initial)
    changed[6:8] = b"\1\0"
    changed[14:16] = b"\0\0"
    changed[22:24] = b"\0\0"
    before = (request(count=3, tsp=BASE + 6), initial, live_state())
    after = (before[0], bytes(changed), before[2])
    return hand_case("manual-overlap-no-timeout-writeback", before, after, 1,
                     wrapped=wrapped)


def full_page_case(*, wrapped=False):
    initial = bytes.fromhex("000000000100ffff") * 510 + bytes(16)
    changed = bytes.fromhex("0000000001000100") * 510 + bytes(16)
    before = (request(count=512, tsp=BASE + 4080), initial, live_state())
    return hand_case("manual-512-records-510-ready", before,
                     (before[0], changed, before[2]), 510, wrapped=wrapped)


def gate_case(kind, *, wrapped=True):
    poison = b"\xF3" * 8992
    normal_user = user_image("000000000100ffff")
    choices = {
        "shape": (request(number=0, count=513, tsp=U64, sigmask=U64),
                  normal_user, (127, 4096, 8992), EIO, ("request", "user", "state")),
        "number": (request(number=0, tsp=U64), normal_user, LENGTHS,
                   ENOSYS, ("user", "state")),
        "null-time": (request(tsp=0, count=0, sigmask=U64), normal_user, LENGTHS,
                      ENOSYS, ("user", "state")),
        "time-span": (request(tsp=BASE + 4081, count=0, sigmask=U64),
                      normal_user, LENGTHS, EFAULT, ("user", "state")),
        "negative-time": (request(count=513, sigmask=U64),
                          user_image(sec=U64), LENGTHS, EINVAL, ("state",)),
        "high-nsec": (request(count=513, sigmask=U64),
                      user_image(ns=4294967296), LENGTHS, EINVAL, ("state",)),
        "positive-time": (request(count=0), user_image(ns=1), LENGTHS,
                          ENOSYS, ("state",)),
        "normal-max-sec": (request(count=0), user_image(sec=9223372036854775807),
                           LENGTHS, ENOSYS, ("state",)),
        "mask": (request(count=0, sigmask=4294967296), normal_user, LENGTHS,
                 ENOSYS, ("state",)),
        "capacity": (request(count=513, pointer=U64), normal_user, LENGTHS,
                     ENOSYS, ("state",)),
        "empty": (request(count=0xFFFFFFFF00000000, pointer=U64,
                          tsp=BASE + 4080, sigsetsize=U64),
                  user_image(time_at=4080), LENGTHS, 0, ("state",)),
        "array-span": (request(pointer=BASE + 4096), normal_user, LENGTHS,
                       EFAULT, ("state",)),
        "owner": (request(), normal_user, LENGTHS, EIO, ()),
    }
    req, user, lengths, value, no_read = choices[kind]
    before = (req, user, poison)
    return hand_case("manual-gate-" + kind, before, before, value,
                     lengths=lengths, no_read=no_read, wrapped=wrapped)


def raw_case(lengths=(U64, 4096, 8992)):
    return {"label": "manual-null-refused-shape", "entry": ENTRY,
            "raw_pointers": [0, 0, 0], "lengths": list(lengths),
            "roots_hex": [], "views": [], "expected_return_u64": EIO,
            "expected_roots_after_hex": [], "no_payload_access": True}


def spec_for(case, *, group="ordinary", variant="correct"):
    return {"group": group, "variant": variant, "case": deepcopy(case)}

def memory_fixture(case, roots, *, protected=False, raw=False, allocation_index=0):
    """Build dictionary bytes and geometry; never allocate host-native memory."""
    memory = {"allocation_index": allocation_index, "protected": protected,
              "raw": raw, "roots": [], "views": []}
    if raw:
        return memory
    for role, encoded in enumerate(roots):
        body = bytes.fromhex(encoded)
        if protected:
            size = ((len(body) + 64 + 4095) // 4096) * 4096
            start = size - len(body)
            whole = bytes([0x91 + role]) * start + body
        else:
            start = 64 + (allocation_index * 3 + role * 5) % 16
            whole = bytes([0x91 + role]) * start + body + bytes([0xB1 + role]) * 64
            size = len(whole)
        description = {
            "base": BASES[role], "body_address": BASES[role] + start,
            "offset": start, "length": len(body), "bytes": size,
            "protected": protected, "readonly_mapping": protected and role != 1,
            "exact_root_end_prot_none": protected,
        }
        memory["roots"].append({"role": role, "description": description,
                                "complete_hex": whole.hex()})
        view = deepcopy(case["views"][role])
        view["address"] = description["body_address"] + view["offset"]
        memory["views"].append(view)
    return memory


def permission_fixture(memory, actions):
    """Actions are explicit hand tuples of phase, role and permission integer."""
    return [{"index": index, "phase": phase, "root": role,
             "address": memory["roots"][role]["description"]["base"],
             "bytes": memory["roots"][role]["description"]["bytes"],
             "protection": protection, "return": 0}
            for index, (phase, role, protection) in enumerate(actions)]


def record_fixture(spec, *, index=0, allocation_index=None, protected=False,
                   before_roots=None, after_roots=None, value=None, actions=()):
    case, raw = spec["case"], spec["group"] == "raw-pointer"
    allocation = index if allocation_index is None else allocation_index
    before_roots = case["roots_hex"] if before_roots is None else before_roots
    after_roots = case.get("expected_roots_after_hex", []) if after_roots is None else after_roots
    before = memory_fixture(case, before_roots, protected=protected, raw=raw,
                            allocation_index=allocation)
    after = memory_fixture(case, after_roots, protected=protected, raw=raw,
                           allocation_index=allocation)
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
    description = memory["roots"][role]["description"]
    description["base"] += delta
    description["body_address"] += delta
    memory["views"][role]["address"] += delta


def assign(record, path, value):
    node = record
    for field in path[:-1]:
        node = node[field]
    node[path[-1]] = value


def hand_wrong_roots(witness, assignments):
    """Literal user-relative byte writes; no incorrect_outcome/model call."""
    roots = [bytearray.fromhex(text) for text in witness["roots_hex"]]
    view = witness["views"][1]
    for relative, encoded in assignments:
        data = bytes.fromhex(encoded)
        first = view["offset"] + relative
        roots[view["root"]][first:first + len(data)] = data
    return [root.hex() for root in roots]


# Independent literal wrong results; native controls never construct these.
WRONG_EXPECTATIONS = {
    "wrong_user_shape_ge": (ENOSYS, ()),
    "wrong_timeout_pointer_low32": (0, ()),
    "wrong_timespec_width_17": (EFAULT, ()),
    "wrong_seconds_unsigned": (ENOSYS, ()),
    "wrong_nanoseconds_low32": (0, ()),
    "wrong_zero_time_or": (0, ()),
    "wrong_mask_before_timespec": (ENOSYS, ()),
    "wrong_empty_before_timespec": (0, ()),
    "wrong_mask_reads_r8": (ENOSYS, ()),
    "wrong_mask_low32": (0, ()),
    "wrong_null_mask_checks_size": (EINVAL, ()),
    "wrong_count_full64": (ENOSYS, ()),
    "wrong_capacity_511": (ENOSYS, ()),
    "wrong_default_mask_321": (0, ((6, "0000"),)),
    "wrong_zero_timeout_writeback": (1, ((6, "00" * 16), (22, "0000"))),
    "wrong_ready_count_high32": (4294967297, ((6, "0100"),)),
}


class PpollContract(unittest.TestCase):
    def setUp(self):
        self.guards = ExitStack()
        self.addCleanup(self.guards.close)
        self.spies = native_guards(self.guards)
        for owner, name in ((adapter, "Buffers"), (adapter.transport, "Allocation"),
                            (adapter.transport, "Buffers"),
                            (adapter.transport, "SealedLibrary")):
            self.spies.append(self.guards.enter_context(
                patch.object(owner, name, side_effect=forbidden_native_action)))

    def tearDown(self):
        for spy in self.spies:
            spy.assert_not_called()

    def accepted(self, spec, row=None, **kwargs):
        if row is None:
            row = record_fixture(spec, **{key: value for key, value in kwargs.items()
                                         if key in {"index", "allocation_index", "protected"}})
        index = kwargs.pop("index", row["index"])
        return adapter.verify_row(row, spec, index, deepcopy(BINDING), **kwargs)

    def rejected(self, spec, row, message=None, **kwargs):
        context = self.assertRaisesRegex(ValueError, message) if message else self.assertRaises(ValueError)
        with context:
            self.accepted(spec, row, **kwargs)

    def test_frozen_new_source_identities(self):
        pins = (
            ("tests/x86_vfs_ppoll_zero_v1_native_adapter.py", 20940,
             "4563af1a5b43b650f39c424fdb8714fc8e3348cba2c758d919b539ff4cdfd1cd"),
            ("tests/x86_vfs_ppoll_zero_v1_native_cases.py", 28315,
             "cc5b4a95b2e067c20a996dd05a1a75fc6500e0d83196d4d52ce67b3f63697824"),
            ("tests/x86_vfs_ppoll_zero_v1_cases.py", 34116,
             "f685d987a7eab814e2bf2f6d25af2c16f94eddb5a591862d68dc62d614183147"),
            ("src/x86_vfs_ppoll_zero_v1.hepta", 23455,
             "cfc920aecd863e3b1606f55bf453e5536e95cc91b269e804a06d85b511d01044"),
        )
        for name, size, digest in pins:
            with self.subTest(path=name):
                data = (ROOT / name).read_bytes()
                self.assertEqual(len(data), size)
                self.assertEqual(hashlib.sha256(data).hexdigest(), digest)

    def test_exact_six_word_types_and_readonly_roles(self):
        self.assertEqual(adapter.signature(), SIGNATURE)
        self.assertEqual(adapter.hia_exports(), {ENTRY: {"parameters": [6, 7, 6], "effects": 14}})
        changed = adapter.signature()
        changed["parameters"][0] = "mutable-void-pointer"
        self.assertEqual(adapter.signature(), SIGNATURE)
        params, result = adapter.ctypes_signature()
        self.assertEqual(params, [C.c_void_p, C.c_uint64] * 3)
        self.assertIs(result, C.c_uint64)
        adapter.verify_function(SimpleNamespace(argtypes=params, restype=result))
        for declaration in (
            SimpleNamespace(argtypes=params[:-1], restype=result),
            SimpleNamespace(argtypes=tuple(params), restype=result),
            SimpleNamespace(argtypes=[C.c_void_p, C.c_uint32] * 3, restype=result),
            SimpleNamespace(argtypes=params, restype=C.c_int64),
        ):
            with self.subTest(declaration=str(declaration)):
                with self.assertRaises(ValueError):
                    adapter.verify_function(declaration)

    def test_complete_unsigned_return_and_pointer_words(self):
        for value in (0, 1, 4294967297, 1 << 63, EINVAL, EIO, U64):
            self.assertEqual(adapter.typed_return(value), value)
        for value in (False, True, -22, U64 + 1, 1.0, "1"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    adapter.typed_return(value)
        case = ready_case()
        pointers = {0: BASES[0], 1: BASES[1], 2: BASES[2]}
        self.assertEqual(adapter.argument_words(case, pointers),
                         [BASES[0] + 3, 128, BASES[1] + 5, 4096, BASES[2] + 7, 8992])
        for bad in ({0: 0, 1: BASES[1], 2: BASES[2]},
                    {0: U64, 1: BASES[1], 2: BASES[2]},
                    {0: True, 1: BASES[1], 2: BASES[2]},
                    {False: BASES[0], 1: BASES[1], 2: BASES[2]}):
            with self.assertRaises(ValueError):
                adapter.argument_words(case, bad)

    def test_independent_manual_positive_records(self):
        for make in (ready_case, closed_case, negative_case, overlap_case, full_page_case):
            case = make()
            with self.subTest(label=case["label"]):
                result = self.accepted(spec_for(case))
                self.assertIs(result["correct_semantics_matched"], True)
                self.assertEqual(result["full_return_u64"], case["expected_return_u64"])
                self.assertEqual(result["logical_after_roots_hex"], case["expected_roots_after_hex"])
                self.assertEqual(result["original_c_calls"], 0)

    def test_manual_gate_order_and_unchanged_complete_owners(self):
        for kind in ("shape", "number", "null-time", "time-span",
                     "negative-time", "high-nsec", "positive-time", "normal-max-sec",
                     "mask", "capacity", "empty", "array-span", "owner"):
            case = gate_case(kind)
            with self.subTest(gate=kind):
                self.assertEqual(case["roots_hex"], case["expected_roots_after_hex"])
                result = self.accepted(spec_for(case))
                self.assertEqual(result["full_return_u64"], case["expected_return_u64"])
                self.assertIs(result["correct_semantics_matched"], True)

    def test_signed64_time_fields_precede_mask_and_empty_checks(self):
        for sec, ns, expected in (
            (U64, 0, EINVAL), (1 << 63, 0, EINVAL),
            (0, U64, EINVAL), (0, 1 << 63, EINVAL),
            (0, 1000000000, EINVAL), (0, 4294967296, EINVAL),
            (0, 4294967297, EINVAL),
            (9223372036854775807, 0, ENOSYS),
            (9223372036854775807, 999999999, ENOSYS),
        ):
            # Non-NULL mask and empty count must not overtake time validation.
            before = (request(count=0, sigmask=U64, sigsetsize=0),
                      user_image(sec=sec, ns=ns), b"\xF3" * 8992)
            case = hand_case("manual-time-width", before, before, expected, no_read=("state",))
            with self.subTest(sec=sec, ns=ns):
                self.assertEqual(self.accepted(spec_for(case))["full_return_u64"], expected)

    def test_null_mask_ignores_full_size_and_count_uses_only_low32(self):
        for size in (0, 1, 7, 8, 16, 0x100000008, 1 << 63, U64):
            with self.subTest(size=size):
                case = ready_case(size=size)
                self.assertEqual(self.accepted(spec_for(case))["full_return_u64"], 1)
        case = ready_case(count=0xABCDEF0100000001)
        self.assertEqual(self.accepted(spec_for(case))["full_return_u64"], 1)
        case = gate_case("mask")
        self.assertEqual(self.accepted(spec_for(case))["full_return_u64"], ENOSYS)

    def test_overlapping_timespec_does_not_reset_published_revents(self):
        case = overlap_case(wrapped=False)
        before = bytes.fromhex(case["roots_hex"][1])
        after = bytes.fromhex(case["expected_roots_after_hex"][1])
        self.assertEqual(before[6:22], bytes(16))
        self.assertEqual(after[6:22], b"\1" + bytes(15))
        self.assertEqual(after[22:24], bytes(2))
        self.assertEqual(case["expected_return_u64"], 1)
        spec = spec_for(case)
        row = record_fixture(spec)
        desc = row["hia"]["after"]["roots"][1]["description"]
        change_byte(row["hia"]["after"], 1, desc["offset"] + 6, 0)
        self.rejected(spec, row, "incomplete or incorrect owner bytes")

    def test_five_guarded_positive_definitions_and_exact_capture_ends(self):
        rows = adapter.controls.protected_positive_cases()
        self.assertEqual(len(rows), 5)
        self.assertEqual([row["expected_return_u64"] for row in rows], [0, 1, 1, 510, 1])
        expected_names = [
            ["state"], [], [], [], [],
        ]
        for index, case in enumerate(rows):
            with self.subTest(label=case["label"]):
                self.assertEqual(case["expected_no_payload_read_views"], expected_names[index])
                contract = case["protection_contract"]
                self.assertEqual(contract["views_with_inaccessible_payload"], expected_names[index])
                self.assertNotIn("noaccess_payload_views", contract)
                for role, view in enumerate(case["views"]):
                    self.assertEqual(view, {"root": role, "offset": 0, "length": LENGTHS[role]})
                    self.assertEqual(len(bytes.fromhex(case["roots_hex"][role])), LENGTHS[role])
                spec = spec_for(case, group="protected")
                actions = (("deny", 2, 0), ("restore", 2, 1)) if index == 0 else ()
                record = record_fixture(spec, index=index, protected=True, actions=actions)
                for role, root in enumerate(record["hia"]["before"]["roots"]):
                    d = root["description"]
                    self.assertEqual(d["body_address"] + LENGTHS[role], d["base"] + d["bytes"])
                    self.assertIs(d["readonly_mapping"], role != 1)
                result = self.accepted(spec, record, protected=True)
                self.assertEqual(result["permission_calls"], 2 if index == 0 else 0)

    def test_guarded_gate_denials_distinguish_timespec_reads_from_state(self):
        actions_by_gate = {
            "shape": (("deny", 0, 0), ("deny", 1, 0), ("deny", 2, 0),
                      ("restore", 2, 1), ("restore", 1, 3), ("restore", 0, 1)),
            "time-span": (("deny", 1, 0), ("deny", 2, 0),
                          ("restore", 2, 1), ("restore", 1, 3)),
            "negative-time": (("deny", 2, 0), ("restore", 2, 1)),
            "empty": (("deny", 2, 0), ("restore", 2, 1)),
        }
        for kind, actions in actions_by_gate.items():
            case = gate_case(kind, wrapped=False)
            spec = spec_for(case, group="protected")
            record = record_fixture(spec, protected=True, actions=actions)
            with self.subTest(gate=kind):
                result = self.accepted(spec, record, protected=True)
                self.assertEqual(result["permission_calls"], len(actions))
        empty = gate_case("empty", wrapped=False)
        self.assertNotIn("user", empty["expected_no_payload_read_views"])
        self.assertEqual(empty["expected_no_payload_read_views"], ["state"])

    def test_raw_null_metadata_has_no_allocated_owner_or_pointer_dereference(self):
        rows = adapter.catalog.raw_pointer_cases()
        self.assertEqual(len(rows), 18)
        self.assertTrue(any(U64 in row["lengths"] for row in rows))
        for index, case in enumerate(rows):
            spec = spec_for(case, group="raw-pointer")
            row = record_fixture(spec, index=index, protected=True)
            with self.subTest(label=case["label"]):
                result = self.accepted(spec, row, protected=True)
                self.assertEqual(result["full_return_u64"], EIO)
                self.assertEqual(result["logical_after_roots_hex"], [])
                self.assertEqual(row["hia"]["before"]["roots"], [])
                self.assertEqual(row["hia"]["before"]["views"], [])
                self.assertEqual(row["permission_events"], [])
        with self.assertRaises(ValueError):
            adapter.argument_words(raw_case(LENGTHS), {}, raw=True)
        with self.assertRaises(ValueError):
            adapter.argument_words(raw_case((True, 4096, 8992)), {}, raw=True)
        spec = spec_for(raw_case(), group="raw-pointer")
        self.rejected(spec, record_fixture(spec), "outside protected child")

    def test_plan_counts_come_from_the_new_ppoll_definitions(self):
        source = (ROOT / "src/x86_vfs_ppoll_zero_v1.hepta").read_text()
        ordinary = list(adapter.plan(source))
        protected = list(adapter.plan(source, protected=True))
        self.assertEqual(len(ordinary), 135)
        self.assertEqual(sum(row["group"] == "ordinary" for row in ordinary), 110)
        self.assertEqual(sum(row["group"] == "retained" for row in ordinary), 9)
        self.assertEqual(sum(row["group"] == "incorrect" for row in ordinary), 16)
        self.assertEqual(len(protected), 87)
        self.assertEqual(sum(row["group"] == "protected" for row in protected), 69)
        self.assertEqual(sum(row["group"] == "raw-pointer" for row in protected), 18)
        self.assertTrue(all(row["variant"] == "correct" for row in protected))
        self.assertEqual(len(ordinary) + len(protected), 222)  # Planned records only.
        for flag in (0, 1, None):
            with self.assertRaises(ValueError):
                list(adapter.plan(source, protected=flag))

    def test_all_sixteen_wrong_records_use_independent_literal_effects(self):
        source = (ROOT / "src/x86_vfs_ppoll_zero_v1.hepta").read_text()
        variants = adapter.controls.variants(source)
        self.assertEqual({name for name, _, _ in variants}, set(WRONG_EXPECTATIONS))
        self.assertEqual(len(variants), 16)
        for name, changed, witness in variants:
            value, writes = WRONG_EXPECTATIONS[name]
            after = hand_wrong_roots(witness, writes)
            spec = spec_for(witness, group="incorrect", variant=name)
            row = record_fixture(spec, value=value, after_roots=after)
            with self.subTest(variant=name):
                self.assertNotEqual(changed, source)
                self.assertEqual(witness["expected_no_payload_read_views"], [])
                self.assertNotIn("protection_contract", witness)
                self.assertNotIn("raw_pointers", witness)
                result = self.accepted(spec, row)
                self.assertIs(result["correct_semantics_matched"], False)
                self.assertEqual(result["full_return_u64"], value)
                self.assertEqual(result["logical_after_roots_hex"], after)
                self.assertEqual(result["original_c_calls"], 0)
                self.assertEqual(result["permission_calls"], 0)
                self.assertNotEqual((value, after),
                                    (witness["expected_return_u64"],
                                     witness["expected_roots_after_hex"]))

    def test_wide_return_and_owner_only_control_cannot_be_normalized_away(self):
        source = (ROOT / "src/x86_vfs_ppoll_zero_v1.hepta").read_text()
        bank = {name: witness for name, _, witness in adapter.controls.variants(source)}
        name = "wrong_ready_count_high32"
        witness = bank[name]
        wrong_after = hand_wrong_roots(witness, ((6, "0100"),))
        self.assertEqual(wrong_after, witness["expected_roots_after_hex"])
        spec = spec_for(witness, group="incorrect", variant=name)
        row = record_fixture(spec, value=4294967297, after_roots=wrong_after)
        self.assertEqual(self.accepted(spec, row)["full_return_u64"], 4294967297)
        for replacement in (1, -4294967295, True, 4294967297.0):
            bad = deepcopy(row)
            bad["hia"]["value"] = replacement
            with self.subTest(replacement=replacement):
                self.rejected(spec, bad)

        name = "wrong_zero_timeout_writeback"
        witness = bank[name]
        value, writes = WRONG_EXPECTATIONS[name]
        after = hand_wrong_roots(witness, writes)
        self.assertEqual(value, witness["expected_return_u64"])
        self.assertNotEqual(after, witness["expected_roots_after_hex"])
        at = witness["views"][1]["offset"] + 6
        self.assertEqual(bytes.fromhex(after[1])[at:at + 16], bytes(16))
        self.assertEqual(bytes.fromhex(witness["expected_roots_after_hex"][1])[at], 1)
        spec = spec_for(witness, group="incorrect", variant=name)
        row = record_fixture(spec, value=1, after_roots=after)
        self.assertIs(self.accepted(spec, row)["correct_semantics_matched"], False)
        bad = record_fixture(spec, value=1,
                             after_roots=witness["expected_roots_after_hex"])
        self.rejected(spec, bad, "incomplete or incorrect owner bytes")

    def test_control_scope_preserves_all_ten_complete_helper_texts(self):
        source = (ROOT / "src/x86_vfs_ppoll_zero_v1.hepta").read_text()

        def text_parts(text):
            # Ordinary delimiter comparison, not an HIA parser or interpreter.
            first = text.index("\nfn ")
            prefix = text[:first + 1]
            pieces = text[first + 1:].split("\nfn ")
            result = {}
            for index, piece in enumerate(pieces):
                body = piece if index == 0 else "fn " + piece
                name = body.split("(", 1)[0][3:]
                result[name] = body
            return prefix, result

        prefix, originals = text_parts(source)
        self.assertEqual(len(originals), 11)
        expected_added = {"wrong_mask_before_timespec", "wrong_empty_before_timespec",
                          "wrong_null_mask_checks_size", "wrong_zero_timeout_writeback"}
        actual_added = set()
        for name, changed, witness in adapter.controls.variants(source):
            with self.subTest(variant=name):
                header, functions = text_parts(changed)
                self.assertEqual(header, prefix)
                self.assertEqual(set(functions), set(originals))
                self.assertNotEqual(functions[ENTRY], originals[ENTRY])
                for helper in originals:
                    if helper != ENTRY:
                        self.assertEqual(functions[helper], originals[helper])
                scope = witness["variant_source_scope"]
                self.assertEqual(scope["target_function"], ENTRY)
                self.assertEqual(scope["complete_function_count"], 11)
                self.assertEqual(scope["unchanged_complete_function_count"], 10)
                self.assertIs(scope["single_unique_text_replacement"], True)
                self.assertIs(scope["outside_target_function_exact"], True)
                self.assertIs(scope["original_blocks_retained"], True)
                self.assertEqual(scope["variant_source_sha256"],
                                 hashlib.sha256(changed.encode()).hexdigest())
                if scope["added_blocks"]:
                    actual_added.add(name)
                    self.assertIs(scope["single_line_substitution"], False)
        self.assertEqual(actual_added, expected_added)
        with self.assertRaises(ValueError):
            adapter.controls.variants(source + "\n")

    def test_wrong_witness_scope_rejects_protection_and_unfixed_hand_data(self):
        source = (ROOT / "src/x86_vfs_ppoll_zero_v1.hepta").read_text()
        name, _, witness = next(row for row in adapter.controls.variants(source)
                                if row[0] == "wrong_ready_count_high32")
        alterations = (
            ("expected_no_payload_read_views", ["state"]),
            ("protection_contract", {"views_with_inaccessible_payload": []}),
            ("raw_pointers", [0, 0, 0]),
            ("variant_witness_ordinary_only", 1),
            ("variant_name", "wrong_count_full64"),
            ("label", "borrowed-unrelated-fixture"),
            ("expected_return_u64", 0),
            ("roots_hex", ["00", *witness["roots_hex"][1:]]),
        )
        for key, value in alterations:
            bad = deepcopy(witness)
            bad[key] = value
            with self.subTest(field=key):
                with self.assertRaises(ValueError):
                    adapter.controls.incorrect_outcome(name, bad)
        with self.assertRaises(ValueError):
            adapter.controls.incorrect_outcome("unknown-control", witness)

    def test_saved_row_rejects_schema_index_binding_and_abi_tampering(self):
        spec = spec_for(ready_case())
        good = record_fixture(spec)
        mutations = (
            (("index",), 1),
            (("index",), False),
            (("comparison",), "original-C"),
            (("original_c",), {"called": True, "value": 1}),
            (("hia", "called"), 1),
            (("hia", "entry"), "native_vfs_poll_zero_v1"),
            (("hia", "signature", "result"), "signed-i64"),
            (("hia", "signature", "parameters", 0), "mutable-void-pointer"),
            (("hia", "argv", 0), good["hia"]["argv"][0] + 1),
            (("hia", "argv", 3), 4095),
            (("hia", "argv", 5), 8992.0),
            (("hia", "library_before", "generation"), 32),
            (("hia", "library_after", "text_sha256"), "bd" * 32),
            (("hia", "value"), 0),
            (("hia", "value"), True),
            (("hia", "value"), 1.0),
            (("hia", "value"), U64 + 1),
            (("hia", "value"), -1),
            (("spec", "case", "label"), "substituted-case"),
        )
        for path, value in mutations:
            bad = deepcopy(good)
            assign(bad, path, value)
            with self.subTest(path=path, value=value):
                self.rejected(spec, bad, index=0)
        for where in ((), ("hia",)):
            bad = deepcopy(good)
            target = bad if not where else bad["hia"]
            target["unsaved-extra-field"] = 0
            with self.assertRaises(ValueError):
                adapter.verify_row(bad, spec, 0, deepcopy(BINDING))
        bad = deepcopy(good)
        del bad["hia"]["library_after"]
        self.rejected(spec, bad)

    def test_every_complete_owner_prefix_payload_tail_and_canary_is_checked(self):
        case = ready_case()
        spec, good = spec_for(case), record_fixture(spec_for(case))
        for phase in ("before", "after"):
            for role, root in enumerate(good["hia"][phase]["roots"]):
                d = root["description"]
                view = case["views"][role]
                positions = (0, d["offset"] - 1, d["offset"],
                             d["offset"] + view["offset"],
                             d["offset"] + view["offset"] + view["length"],
                             d["offset"] + d["length"] - 1, d["bytes"] - 1)
                for position in positions:
                    bad = deepcopy(good)
                    original = bytes.fromhex(root["complete_hex"])[position]
                    change_byte(bad["hia"][phase], role, position, original ^ 1)
                    with self.subTest(phase=phase, role=role, byte=position):
                        self.rejected(spec, bad)
        for phase in ("before", "after"):
            bad = deepcopy(good)
            root = bad["hia"][phase]["roots"][1]
            root["complete_hex"] = root["complete_hex"][:-2]
            self.rejected(spec, bad, "incomplete or incorrect owner bytes")
            bad = deepcopy(good)
            root = bad["hia"][phase]["roots"][1]
            root["complete_hex"] = root["complete_hex"].upper()
            self.rejected(spec, bad, "canonical lowercase hex required")

    def test_owner_and_view_geometry_requires_exact_words_and_complete_shape(self):
        spec = spec_for(ready_case())
        good = record_fixture(spec)
        d = good["hia"]["before"]["roots"][0]["description"]
        v = good["hia"]["before"]["views"][0]
        changes = (
            (("allocation_index",), True),
            (("protected",), 0),
            (("raw",), 0),
            (("roots", 0, "role"), False),
            (("roots", 0, "description", "base"), U64),
            (("roots", 0, "description", "body_address"), d["body_address"] + 1),
            (("roots", 0, "description", "offset"), 63),
            (("roots", 0, "description", "length"), d["length"] - 1),
            (("roots", 0, "description", "bytes"), d["bytes"] + 1),
            (("roots", 0, "description", "readonly_mapping"), True),
            (("roots", 0, "description", "exact_root_end_prot_none"), True),
            (("views", 0, "root"), 1),
            (("views", 0, "offset"), v["offset"] + 1),
            (("views", 0, "length"), v["length"] - 1),
            (("views", 0, "address"), v["address"] + 1),
            (("views", 0, "address"), float(v["address"])),
        )
        for path, value in changes:
            bad = deepcopy(good)
            assign(bad["hia"]["before"], path, value)
            with self.subTest(path=path):
                self.rejected(spec, bad)
        for field in ("roots", "views"):
            bad = deepcopy(good)
            bad["hia"]["before"][field].pop()
            self.rejected(spec, bad, "three complete physical owners")
        bad = deepcopy(good)
        bad["hia"]["before"]["roots"][0]["description"]["extra"] = 0
        self.rejected(spec, bad, "description shape")

    def test_physical_alias_checks_include_canaries_and_guard_pages(self):
        case = ready_case(wrapped=False)
        spec = spec_for(case)
        ordinary = record_fixture(spec)
        first = ordinary["hia"]["before"]["roots"][0]["description"]
        second = ordinary["hia"]["before"]["roots"][1]["description"]
        # Only one enclosing canary byte overlaps; captured user payloads do not.
        target = first["base"] + first["bytes"] - 1
        move_owner(ordinary["hia"]["before"], 1, target - second["base"])
        self.rejected(spec, ordinary, "physical owners or guard pages overlap")

        spec = spec_for(case, group="protected")
        guarded = record_fixture(spec, protected=True)
        first = guarded["hia"]["before"]["roots"][0]["description"]
        second = guarded["hia"]["before"]["roots"][1]["description"]
        # Payload mappings are disjoint, but the adjacent guard-page spans overlap.
        target = first["base"] + first["bytes"] + 4096
        move_owner(guarded["hia"]["before"], 1, target - second["base"])
        self.rejected(spec, guarded, "physical owners or guard pages overlap", protected=True)

        moved = record_fixture(spec, protected=True)
        move_owner(moved["hia"]["after"], 0, 0x20000000)
        self.rejected(spec, moved, "native call replaced or moved captured owners", protected=True)

    def test_protected_mapping_roles_alignment_and_guard_overflow_are_checked(self):
        spec = spec_for(ready_case(wrapped=False), group="protected")
        good = record_fixture(spec, protected=True)
        self.accepted(spec, good, protected=True)
        changes = (
            (("roots", 0, "description", "readonly_mapping"), False),
            (("roots", 1, "description", "readonly_mapping"), True),
            (("roots", 2, "description", "readonly_mapping"), 1),
            (("roots", 0, "description", "exact_root_end_prot_none"), False),
            (("roots", 0, "description", "protected"), 1),
        )
        for path, value in changes:
            bad = deepcopy(good)
            assign(bad["hia"]["before"], path, value)
            with self.subTest(path=path):
                self.rejected(spec, bad, "physical mapping flags", protected=True)
        unaligned = deepcopy(good)
        move_owner(unaligned["hia"]["before"], 0, 1)
        self.rejected(spec, unaligned, "whole guarded owner geometry changed", protected=True)
        overflow = deepcopy(good)
        d = overflow["hia"]["before"]["roots"][0]["description"]
        move_owner(overflow["hia"]["before"], 0, 4096 - d["base"])
        self.rejected(spec, overflow, "guard-page span overflow", protected=True)
        bad = deepcopy(good)
        change_byte(bad["hia"]["before"], 2, 0, 0)
        self.rejected(spec, bad, "complete protected prefix changed", protected=True)

    def test_permission_receipts_require_exact_deny_and_reverse_restore_events(self):
        case = gate_case("shape", wrapped=False)
        spec = spec_for(case, group="protected")
        actions = (("deny", 0, 0), ("deny", 1, 0), ("deny", 2, 0),
                   ("restore", 2, 1), ("restore", 1, 3), ("restore", 0, 1))
        good = record_fixture(spec, protected=True, actions=actions)
        self.assertEqual(self.accepted(spec, good, protected=True)["permission_calls"], 6)
        for field, value in (
            ("index", True), ("phase", "restore"), ("root", 1),
            ("address", BASES[0] + 4096), ("bytes", 127),
            ("protection", False), ("return", -1),
        ):
            bad = deepcopy(good)
            bad["permission_events"][0][field] = value
            with self.subTest(field=field):
                self.rejected(spec, bad, "mprotect scope/order/return", protected=True)
        for events in ([], good["permission_events"][:-1],
                       list(reversed(good["permission_events"])),
                       good["permission_events"] + [deepcopy(good["permission_events"][-1])]):
            bad = deepcopy(good)
            bad["permission_events"] = events
            self.rejected(spec, bad, "mprotect scope/order/return", protected=True)
        bad = deepcopy(good)
        bad["permission_events"][4]["protection"] = 1  # User must regain RW.
        self.rejected(spec, bad, "mprotect scope/order/return", protected=True)
        ordinary_spec = spec_for(ready_case())
        ordinary = record_fixture(ordinary_spec)
        ordinary["permission_events"] = deepcopy(good["permission_events"][:1])
        self.rejected(ordinary_spec, ordinary, "mprotect scope/order/return")

    def test_model_agreement_never_replaces_the_fixed_hand_expectations(self):
        case = ready_case()
        for field, value in (
            ("expected_return_u64", 0),
            ("expected_return_u64", True),
            ("expected_roots_after_hex", list(case["roots_hex"])),
        ):
            bad_case = deepcopy(case)
            bad_case[field] = value
            spec = spec_for(bad_case)
            row = record_fixture(spec)
            with self.subTest(field=field):
                self.rejected(spec, row, "independent hand expectations and model disagree")
        # Even a semantically irrelevant owner prefix must match the actual fixed input.
        different = list(case["roots_hex"])
        changed = bytearray.fromhex(different[2])
        changed[0] ^= 1
        different[2] = changed.hex()
        spec = spec_for(case)
        row = record_fixture(spec, before_roots=different)
        self.rejected(spec, row, "actual before-owner differs from the fixed hand fixture",
                      before_roots=different)

    def test_caller_assignments_are_exact_separate_bounded_byte_updates(self):
        roots = ["aabbcc", "11223344", "5566"]
        updates = [{"root": 0, "offset": 1, "data_hex": "dd"},
                   {"root": 1, "offset": 4, "data_hex": ""},
                   {"root": 2, "offset": 0, "data_hex": "0708"}]
        self.assertEqual(adapter.updated_roots(roots, updates),
                         ["aaddcc", "11223344", "0708"])
        self.assertEqual(roots, ["aabbcc", "11223344", "5566"])
        for update in (
            {"root": 3, "offset": 0, "data_hex": ""},
            {"root": True, "offset": 0, "data_hex": ""},
            {"root": 0, "offset": -1, "data_hex": "00"},
            {"root": 0, "offset": True, "data_hex": "00"},
            {"root": 0, "offset": 3, "data_hex": "00"},
            {"root": 0, "offset": 4, "data_hex": ""},
            {"root": 0, "offset": 0, "data_hex": "AA"},
            {"root": 0, "offset": 0, "data_hex": "0"},
            {"root": 0, "offset": 0, "data_hex": "00", "implicit_reset": True},
        ):
            with self.subTest(update=update):
                with self.assertRaises(ValueError):
                    adapter.updated_roots(roots, [update])
        with self.assertRaises(ValueError):
            adapter.updated_roots(roots, tuple(updates))
        with self.assertRaises(ValueError):
            adapter.updated_roots(roots[:2], updates)

    def test_retained_nine_steps_carry_observed_owners_and_separate_caller_bytes(self):
        sessions = adapter.catalog.persistent_cases()
        self.assertEqual(len(sessions), 1)
        session = sessions[0]
        self.assertEqual(len(session["steps"]), 9)
        expected_values = (2, 2, 2, 2, 2, ENOSYS, EINVAL, ENOSYS, 2)
        expected_revents = ((1, 4), (1, 4), (1, 32), (32, 32), (32, 4),
                            (32, 4), (32, 4), (32, 4), (32, 4))
        previous, carried = None, None
        for step, case in enumerate(session["steps"]):
            self.assertEqual(case["expected_return_u64"], expected_values[step])
            if previous is None:
                carried = list(case["roots_hex"])
            else:
                # Apply only the explicit caller's literal assignments to the
                # preceding synthetic observation, never a model-made owner.
                data = [bytearray.fromhex(value) for value in carried]
                for change in case["caller_updates"]:
                    replacement = bytes.fromhex(change["data_hex"])
                    start = change["offset"]
                    data[change["root"]][start:start + len(replacement)] = replacement
                carried = [owner.hex() for owner in data]
                self.assertEqual(carried, case["roots_hex"])
            spec = spec_for(case, group="retained")
            spec.update(session=session["label"], step=step, steps=9)
            record = record_fixture(spec, index=step, allocation_index=73,
                                    before_roots=carried)
            with self.subTest(step=step, label=case["label"]):
                result = self.accepted(spec, record, allocation_index=73,
                                       before_roots=carried)
                self.assertEqual(result["full_return_u64"], expected_values[step])
                if previous is not None:
                    check = adapter.verify_retained_transition(previous, record)
                    self.assertEqual(check, {
                        "transition": True,
                        "caller_assignments": len(case["caller_updates"]),
                    })
                user = bytes.fromhex(case["expected_roots_after_hex"][1])
                start = case["views"][1]["offset"]
                actual_revents = tuple(int.from_bytes(user[start + 8 * i + 6:
                                                           start + 8 * i + 8], "little")
                                       for i in range(2))
                self.assertEqual(actual_revents, expected_revents[step])
                self.assertEqual(result["original_c_calls"], 0)
                self.assertEqual(result["permission_calls"], 0)
                # Slice the actual supplied complete physical snapshot for the
                # next step; no model, outcomes() or expected-owner reseeding.
                carried = []
                for root in record["hia"]["after"]["roots"]:
                    d = root["description"]
                    complete = bytes.fromhex(root["complete_hex"])
                    carried.append(complete[d["offset"]:d["offset"] + d["length"]].hex())
                self.assertEqual(carried, case["expected_roots_after_hex"])
            previous = record

    def test_retained_transition_rejects_reset_history_scope_and_owner_changes(self):
        session = adapter.catalog.persistent_cases()[0]

        def record_at(step):
            spec = spec_for(session["steps"][step], group="retained")
            spec.update(session=session["label"], step=step, steps=9)
            return record_fixture(spec, index=step, allocation_index=91)

        previous, current = record_at(2), record_at(3)
        self.assertTrue(adapter.verify_retained_transition(previous, current)["transition"])
        replacements = (
            (("spec", "group"), "ordinary"),
            (("spec", "session"), "other-owner-session"),
            (("spec", "step"), 4),
            (("spec", "step"), True),
            (("spec", "steps"), 8),
            (("spec", "case", "caller_updates"), []),
            (("hia", "library_before", "generation"), 32),
        )
        for path, value in replacements:
            bad = deepcopy(current)
            assign(bad, path, value)
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    adapter.verify_retained_transition(previous, bad)
        reset = deepcopy(current)
        reset["hia"]["before"] = memory_fixture(
            current["spec"]["case"], session["steps"][0]["roots_hex"], allocation_index=91)
        with self.assertRaisesRegex(ValueError, "actual bytes were overwritten"):
            adapter.verify_retained_transition(previous, reset)
        moved = deepcopy(current)
        move_owner(moved["hia"]["before"], 0, 0x20000000)
        with self.assertRaisesRegex(ValueError, "owner identities changed"):
            adapter.verify_retained_transition(previous, moved)
        changed_previous = deepcopy(previous)
        d = changed_previous["hia"]["after"]["roots"][1]["description"]
        position = d["offset"] + previous["spec"]["case"]["views"][1]["offset"] + 7
        change_byte(changed_previous["hia"]["after"], 1, position, 0x55)
        with self.assertRaisesRegex(ValueError, "actual bytes were overwritten"):
            adapter.verify_retained_transition(changed_previous, current)

    def test_raw_records_reject_fabricated_owners_pointers_and_truncated_errors(self):
        spec = spec_for(raw_case(), group="raw-pointer")
        good = record_fixture(spec, protected=True)
        self.assertEqual(self.accepted(spec, good, protected=True)["full_return_u64"], EIO)
        for path, value in (
            (("hia", "argv", 0), 1),
            (("hia", "argv", 1), U64 & 0xFFFFFFFF),
            (("hia", "value"), EIO & 0xFFFFFFFF),
            (("hia", "value"), -5),
            (("hia", "before", "roots"), [{"fabricated": True}]),
            (("hia", "after", "views"), [{"fabricated": True}]),
            (("hia", "before", "protected"), 1),
            (("hia", "after", "raw"), False),
        ):
            bad = deepcopy(good)
            assign(bad, path, value)
            with self.subTest(path=path):
                self.rejected(spec, bad, protected=True)
        bad = deepcopy(good)
        bad["permission_events"] = [{"fabricated_mprotect": True}]
        self.rejected(spec, bad, "mprotect scope/order/return", protected=True)

    def test_source_control_definition_report_does_not_claim_execution(self):
        source = (ROOT / "src/x86_vfs_ppoll_zero_v1.hepta").read_text()
        report = adapter.controls.verify_inputs(source, ROOT)
        self.assertEqual(report["status"], "SOURCE_CONTROL_DEFINITIONS_BOUND")
        self.assertEqual(report["variant_count"], 16)
        self.assertEqual(report["protected_positive_count"], 5)
        self.assertEqual({row["name"] for row in report["returning_variants"]},
                         set(WRONG_EXPECTATIONS))
        for field in ("model_calls", "source_vm_calls", "compiler_runs",
                      "native_subject_calls", "original_c_calls", "guest_executions"):
            self.assertEqual(report[field], 0)
        for row in report["returning_variants"]:
            value, _ = WRONG_EXPECTATIONS[row["name"]]
            self.assertEqual(row["wrong_return_u64"], value)
            self.assertEqual(row["scope"]["execution_status"], "EXPECTED_ONLY")
        paths = adapter.controls.source_paths(ROOT)
        self.assertIn(ROOT / "tests/x86_vfs_ppoll_zero_v1_native_cases.py", paths)
        self.assertIn(ROOT / "tests/x86_vfs_ppoll_zero_v1_cases.py", paths)
        self.assertIn(ROOT / "src/x86_vfs_ppoll_zero_v1.hepta", paths)
        self.assertEqual(len(paths), len(set(paths)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
