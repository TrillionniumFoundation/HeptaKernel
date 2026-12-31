#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Focused models and bounded interpretation of actual itimerspec64 HIA source.

This file is prepared source, not an execution receipt. Its future test run uses
only this new suite. The pinned old module supplies generic HiaText/View classes;
its old suite, main, corpus, author and reference are never invoked here.
Interpreted byte accesses are not compiled/native memory-access observations.
"""
from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import importlib
import json
from pathlib import Path
import stat
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ENTRY = "native_linux_itimerspec64_valid_v1"
SOURCE = "src/linux_itimerspec64_valid_v1.hepta"
ABI = "compatibility/native-linux-itimerspec64-valid-v1-abi.json"
CATALOG = "tests/linux_itimerspec64_valid_v1_cases.py"
GENERIC_VM = "tests/test_author_linux_time64_values_v1.py"
PROVIDER = "src/linux_time64_predicates_v1.hepta"
AUTHOR = "tools/author_linux_itimerspec64_valid_v1.py"
C_LOCK = "compatibility/native-linux-itimerspec64-valid-v1-linux-source-lock.json"
C_SOURCE = "tests/linux_itimerspec64_valid_v1_reference.c"
U64 = (1 << 64) - 1
SIGN = 1 << 63
S64_MAX = SIGN - 1
BILLION = 1_000_000_000
EINVAL = 18_446_744_073_709_551_594
READER = "itv_read_word_v1"
OLD_READER = "ltp_read_word_v1"
MAX_VM_INVOCATIONS = 224
MAX_VM_STEPS_PER_INVOCATION = 1024
PINS = {
    SOURCE: (3846, "72323fea194007fa8600204dce68206f610d3c7334fa620704f3713b631bf17b",
             "35c0de8945d4cc1bb6fc2b38139b697185013afb"),
    ABI: (5489, "01567ba8bd570576949c80530066e44d1917cbbeeacb2804e0f9630f28e49004",
          "1f565c82ee2c278c93696f0cbfb3df1491396739"),
    CATALOG: (15708, "3b7611bcc8f01e270ff778564fa55e0d1814531d96fe93f96fe20648ecdd9171",
              "aa05153095894e8f8af65332a728fb945cf86cc9"),
    GENERIC_VM: (25934, "622dc52b3257d618d768bee3bbe0e34a4dca71989c624da9eaddfb67289011ab",
                 "b504d794ca2c9ffc630a0f3cf625216260a45b23"),
    PROVIDER: (3919, "86a724243a7fd19a5dc62b12d3efb8c91f609ec0c008ed6303d15db398100ca8",
               "edd6e1c120f87cc3719122f13cfbec7ece3a9826"),
    AUTHOR: (14189, "758646de6105bd1ba7ae7c1206275c123acd80e32cf6098e42c8ebcd2be27836",
             "bdbdb6e846877098814835b61750c7d111ab24de"),
    C_LOCK: (16283, "32e54b5db3bf8ba3938120b0c6a1a9c6d274f9ed49c51a96d278f13ecaa716d8",
             "6db54d24bedc2674a478ad36ec69673f2528de92"),
    C_SOURCE: (3572, "f9d586dc79c36406f2079803ffd208c9352bb2873d9637afe9be0602a3f3cf80",
               "ffa7dbed61e83ed5d0fb966cf32e6881e9ebe8f0"),
}
EXPECTED_VARIANTS = (
    "ignores-interval-seconds", "ignores-interval-nanoseconds",
    "ignores-value-seconds", "ignores-value-nanoseconds",
    "nanoseconds-inclusive", "nanoseconds-low32",
    "uses-strict-seconds", "uses-settod-seconds", "true-returns-zero",
    "false-returns-true", "true-returns-wide", "accepts-oversize",
)
REFUSED_RESIDENT_LENGTHS = (
    *range(32), 33, 34, 39, 40, 63, 64, 65, 255, 256, 4095, 4096, 4097,
)
EXPECTED_RAW_LENGTHS = (
    *range(32), 33, 63, 64, 255, 256, 4095, 4096, 65535,
    (1 << 32) - 1, 1 << 32, (1 << 32) + 32,
    SIGN - 1, SIGN, SIGN + 32, U64 - 1, U64,
)
HAND_VECTORS = (
    ("zero", (0, 0, 0, 0), 1, 32),
    ("one", (1, 1, 1, 1), 1, 32),
    ("maximum", (S64_MAX, BILLION - 1, S64_MAX, BILLION - 1), 1, 32),
    ("interval-max", (S64_MAX, 0, 0, 0), 1, 32),
    ("value-max", (0, 0, S64_MAX, 0), 1, 32),
    ("interval-strict-equality", (9_223_372_036, 0, 0, 0), 1, 32),
    ("value-strict-equality", (0, 0, 9_223_372_036, 0), 1, 32),
    ("interval-settod-equality", (8_277_292_036, 0, 0, 0), 1, 32),
    ("value-settod-equality", (0, 0, 8_277_292_036, 0), 1, 32),
    ("interval-seconds-sign", (SIGN, 0, 0, 0), 0, 8),
    ("interval-seconds-ones", (U64, 0, 0, 0), 0, 8),
    ("value-seconds-sign", (0, 0, SIGN, 0), 0, 24),
    ("value-seconds-ones", (0, 0, U64, 0), 0, 24),
    ("interval-ns-limit", (0, BILLION, 0, 0), 0, 16),
    ("value-ns-limit", (0, 0, 0, BILLION), 0, 32),
    ("interval-ns-minus-one", (0, -1, 0, 0), 0, 16),
    ("value-ns-minus-one", (0, 0, 0, -1), 0, 32),
    ("interval-ns-sign", (0, SIGN, 0, 0), 0, 16),
    ("value-ns-sign", (0, 0, 0, SIGN), 0, 32),
    ("interval-ns-low32-zero", (0, 1 << 32, 0, 0), 0, 16),
    ("value-ns-low32-zero", (0, 0, 0, 1 << 32), 0, 32),
    ("interval-ns-wide-low", (0, (1 << 32) + BILLION - 1, 0, 0), 0, 16),
    ("value-ns-wide-low", (0, 0, 0, (1 << 32) + BILLION - 1), 0, 32),
    ("seconds-wide", (1 << 32, 0, 1 << 32, 0), 1, 32),
    ("interval-short-circuit", (-1, -1, -1, -1), 0, 8),
    ("interval-ns-short-circuit", (0, -1, -1, -1), 0, 16),
    ("value-short-circuit", (0, 0, -1, -1), 0, 24),
    ("last-byte-ns", (0, 0, 0, 1 << 56), 0, 32),
    ("last-byte-interval-seconds", (1 << 56, 0, 0, 0), 1, 32),
    ("last-byte-value-seconds", (0, 0, 1 << 56, 0), 1, 32),
    ("nsec-below-limit", (0, BILLION - 2, 0, BILLION - 1), 1, 32),
    ("nsec-above-limit", (0, BILLION + 1, 0, 0), 0, 16),
)
OBSERVATIONS = []
INDEPENDENT_MODEL_CHECKS = Counter()
DETAILS = {}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def pinned_bytes(relative):
    path = ROOT / relative
    for parent in path.parents:
        if parent == ROOT.parent:
            break
        if parent.is_symlink():
            raise AssertionError("symlinked source directory: " + str(parent))
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o644:
        raise AssertionError("source must be a regular mode-0644 file: " + relative)
    raw = path.read_bytes()
    size, digest, blob = PINS[relative]
    if identity(raw) != {"bytes": size, "sha256": digest}:
        raise AssertionError("frozen source identity changed: " + relative)
    actual_blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    if actual_blob != blob:
        raise AssertionError("frozen Git blob identity changed: " + relative)
    return raw


def encode_words(values):
    """Independent byte construction: no catalog packer or struct import."""
    return bytes(((value & U64) >> (8 * byte)) & 255
                 for value in values for byte in range(8))


def decode_words(raw):
    if len(raw) != 32:
        raise AssertionError("independent decoding requires exactly 32 bytes")
    result = []
    for start in (0, 8, 16, 24):
        word = 0
        for byte in range(8):
            word |= raw[start + byte] << (8 * byte)
        result.append(word)
    return tuple(result)


def signed64(word):
    """Interpret the sign bit without signed struct unpacking."""
    if type(word) is not int or not 0 <= word <= U64:
        raise AssertionError("raw u64 required")
    return (word & S64_MAX) - (word & SIGN)


def expected_validity(values):
    isec, ins, vsec, vns = values
    return (signed64(isec) >= 0 and ins < BILLION
            and signed64(vsec) >= 0 and vns < BILLION)


def expected_reads(values):
    """Source-flow expectation only; this does not model compiled access order."""
    isec, ins, vsec, vns = values
    if signed64(isec) < 0:
        return list(range(8))
    if ins >= BILLION:
        return list(range(16))
    if signed64(vsec) < 0:
        return list(range(24))
    return list(range(32))


def expected_result(row, *, before_roots_hex=None):
    roots = list(row["roots_hex"] if before_roots_hex is None else before_roots_hex)
    if len(roots) != 1 or len(row["views"]) != 1:
        raise AssertionError("one resident physical owner and one view required")
    view = row["views"][0]
    owner = bytes.fromhex(roots[0])
    start, length = view["offset"], view["length"]
    if view["root"] != 0 or start < 0 or length < 0 or start + length > len(owner):
        raise AssertionError("view must stay in its complete physical owner")
    admitted = length == 32
    c_result = expected_validity(decode_words(owner[start:start + 32])) if admitted else None
    return {"return_u64": int(c_result) if admitted else EINVAL,
            "admitted": admitted, "original_c_admitted": admitted,
            "original_c_return": c_result, "roots_after_hex": roots}


class ReadOnlyWindow:
    """A bounded view of the actual retained bytearray, with no copied payload."""
    def __init__(self, owner, offset, length, allowed_reads):
        if type(owner) is not bytearray or not 0 <= offset <= len(owner):
            raise AssertionError("real resident bytearray owner required")
        if not 0 <= length <= len(owner) - offset:
            raise AssertionError("view escapes owner")
        self.owner = owner
        self.offset = offset
        self.length = length
        self.allowed_reads = frozenset(allowed_reads)
        self.reads = []

    def __len__(self):
        return self.length

    def __getitem__(self, index):
        if type(index) is not int or not 0 <= index < self.length:
            raise AssertionError("byte access outside captured view")
        self.reads.append(index)
        if index not in self.allowed_reads:
            raise AssertionError("read passed the expected source short circuit")
        return self.owner[self.offset + index]

    def __setitem__(self, index, value):
        raise AssertionError("readonly source view received a store")


class NoReadData:
    """Only representable lengths; this object is not a native NULL pointer."""
    def __init__(self, length):
        if type(length) is not int or not 0 <= length <= sys.maxsize or length == 32:
            raise AssertionError("representable refused length required")
        self.length = length
        self.attempted_accesses = 0

    def __len__(self):
        return self.length

    def __getitem__(self, index):
        self.attempted_accesses += 1
        raise AssertionError("refused shape attempted a read")

    def __setitem__(self, index, value):
        self.attempted_accesses += 1
        raise AssertionError("refused shape attempted a write")


class ItimerspecCasesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        OBSERVATIONS.clear()
        INDEPENDENT_MODEL_CHECKS.clear()
        DETAILS.clear()
        cls.files = {relative: pinned_bytes(relative) for relative in PINS}
        cls.source = cls.files[SOURCE].decode("ascii")
        cls.abi = json.loads(cls.files[ABI])
        cls.inputs = {relative: {**identity(raw), "git_blob": PINS[relative][2], "mode": 0o644}
                      for relative, raw in cls.files.items()}
        # Import only these pinned source modules. No old suite or main is called.
        sys.dont_write_bytecode = True
        sys.path.insert(0, str(ROOT / "tests"))
        cls.catalog = importlib.import_module("linux_itimerspec64_valid_v1_cases")
        cls.generic = importlib.import_module("test_author_linux_time64_values_v1")
        for module, relative in ((cls.catalog, CATALOG), (cls.generic, GENERIC_VM)):
            if Path(module.__file__).resolve() != (ROOT / relative).resolve():
                raise AssertionError("import did not use the pinned source file")
        cls.HiaText = cls.generic.HiaText
        cls.View = cls.generic.View

        class NoReadView(cls.View):
            def __init__(self, length):
                super().__init__(b"", False)
                self.data = NoReadData(length)

        cls.NoReadView = NoReadView
        cls.ordinary = list(cls.catalog.cases())
        cls.protected = list(cls.catalog.protected_cases())
        cls.raw = list(cls.catalog.raw_pointer_cases())
        cls.retained = list(cls.catalog.persistent_cases())
        cls.wrong = list(cls.catalog.variants(cls.source))

    def check_model(self, row, *, before_roots_hex=None, group="hand"):
        before = deepcopy(row)
        override_before = deepcopy(before_roots_hex)
        expected = expected_result(row, before_roots_hex=before_roots_hex)
        actual = self.catalog.model(row, before_roots_hex=before_roots_hex)
        INDEPENDENT_MODEL_CHECKS[group] += 1
        self.assertEqual(actual, expected, row["id"])
        self.assertIs(type(actual["return_u64"]), int)
        self.assertTrue(0 <= actual["return_u64"] <= U64)
        self.assertIs(type(actual["admitted"]), bool)
        self.assertIs(type(actual["original_c_admitted"]), bool)
        if expected["original_c_admitted"]:
            self.assertIs(type(actual["original_c_return"]), bool)
            self.assertIs(actual["original_c_return"], expected["original_c_return"])
        else:
            self.assertIsNone(actual["original_c_return"])
        self.assertEqual(row, before, row["id"])
        self.assertEqual(before_roots_hex, override_before, row["id"])
        return expected

    def observe(self, label, group, source, view, expected, reads):
        self.assertLess(len(OBSERVATIONS), MAX_VM_INVOCATIONS)
        vm = self.HiaText(source)
        record = {
            "id": label, "group": group,
            "source_sha256": hashlib.sha256(source.encode("ascii")).hexdigest(),
            "expected_return_u64_decimal": str(expected),
            "returned": False, "checks_passed": False,
        }
        OBSERVATIONS.append(record)
        try:
            actual = vm.invoke(ENTRY, (view,))
            record["returned"] = True
            record["return_u64_decimal"] = str(actual)
        finally:
            record.update(source_IR_steps=vm.steps, byte_loads=vm.loads, byte_stores=vm.stores,
                          function_calls=dict(vm.calls), operations=dict(vm.operations))
        self.assertIs(type(actual), int)
        self.assertGreaterEqual(actual, 0)
        self.assertLessEqual(actual, U64)
        self.assertEqual(actual, expected, label)
        self.assertEqual(vm.loads, len(reads), label)
        self.assertEqual(vm.stores, 0, label)
        self.assertLessEqual(vm.steps, MAX_VM_STEPS_PER_INVOCATION, label)
        self.assertEqual(vm.calls[ENTRY], 1)
        self.assertLessEqual(vm.calls[READER], 4)
        self.assertEqual(set(vm.calls) - {ENTRY, READER}, set())
        if isinstance(view.data, NoReadData):
            self.assertEqual(reads, [])
            self.assertEqual(view.data.attempted_accesses, 0)
            self.assertEqual(vm.calls[READER], 0)
            record["no_access_attempts"] = view.data.attempted_accesses
            record["reads"] = []
        else:
            self.assertIsInstance(view.data, ReadOnlyWindow)
            self.assertEqual(view.data.reads, reads, label)
            record["reads"] = list(view.data.reads)
        record["checks_passed"] = True
        return record

    def observe_owner(self, row, group, *, owner=None, source=None, expected=None, reads=None):
        if owner is None:
            owner = bytearray.fromhex(row["roots_hex"][0])
        before = bytes(owner)
        view_info = row["views"][0]
        if expected is None:
            expected = expected_result(row, before_roots_hex=[owner.hex()])["return_u64"]
        if reads is None:
            if view_info["length"] == 32:
                start = view_info["offset"]
                reads = expected_reads(decode_words(before[start:start + 32]))
            else:
                reads = []
        window = ReadOnlyWindow(owner, view_info["offset"], view_info["length"], reads)
        view = self.View(b"", False)
        view.data = window
        self.assertIs(window.owner, owner)
        record = self.observe(row["id"], group, self.source if source is None else source,
                              view, expected, reads)
        after = bytes(owner)
        record["owner_before"] = identity(before)
        record["owner_after"] = identity(after)
        record["complete_owner_bytes_compared"] = len(owner)
        record["owner_comparison_passed"] = before == after
        record["checks_passed"] = record["checks_passed"] and before == after
        self.assertEqual(after, before, row["id"])
        self.assertFalse(view.mutable)
        return record

    def test_constants_and_independent_bitwise_signed_words(self):
        c = self.catalog
        self.assertEqual((c.ENTRY, c.U64, c.SIGN, c.S64_MAX, c.NSEC_PER_SEC, c.EINVAL),
                         (ENTRY, U64, SIGN, S64_MAX, BILLION, EINVAL))
        self.assertEqual(c.EXPORTS, {"valid": ENTRY})
        self.assertEqual(c.FIELD_NAMES, ("interval_seconds", "interval_nanoseconds",
                                        "value_seconds", "value_nanoseconds"))
        self.assertEqual(c.SOURCE, SOURCE)
        for raw, expected in ((0, 0), (1, 1), (S64_MAX, S64_MAX), (SIGN, -SIGN),
                              (SIGN + 1, -SIGN + 1), (U64 - 1, -2), (U64, -1)):
            with self.subTest(raw=raw):
                self.assertEqual(signed64(raw), expected)
        for values in ((0, 0, 0, 0), (-SIGN, -1, 1, S64_MAX),
                       (U64, SIGN, 1 << 32, 0x0102030405060708)):
            encoded = encode_words(values)
            self.assertEqual(c.words(values), encoded)
            self.assertEqual(decode_words(encoded), tuple(value & U64 for value in values))
        self.assertEqual(encode_words((0x0102030405060708, 0, 0, 0))[:8],
                         b"\x08\x07\x06\x05\x04\x03\x02\x01")
        self.assertEqual(EINVAL, U64 - 21)
        self.assertEqual(EINVAL & 0xFFFFFFFF, 4_294_967_274)
        self.assertNotEqual(EINVAL, EINVAL & 0xFFFFFFFF)

    def test_case_builder_keeps_complete_physical_owners(self):
        values = (0x0102030405060708, 0x1122334455667788, S64_MAX, U64)
        raw = encode_words(values)
        for length in (0, 7, 31, 32, 33, 40):
            for offset, tail, fill in ((0, 0, 0xA7), (1, 3, 0x5C), (7, 9, 0xA7)):
                with self.subTest(length=length, offset=offset):
                    row = self.catalog.case("builder", *values, view_length=length,
                                            offset=offset, tail=tail, fill=fill)
                    expected = bytearray([fill] * (offset + length + tail))
                    expected[offset:offset + min(32, length)] = raw[:min(32, length)]
                    self.assertEqual(row, {"id": "builder", "entry": ENTRY,
                                           "roots_hex": [expected.hex()],
                                           "views": [{"root": 0, "offset": offset, "length": length}]})

    def test_public_abi_source_and_complete_helper_provenance(self):
        source, abi = self.source, self.abi
        program = self.HiaText(source)
        self.assertEqual(program.exports, (ENTRY,))
        self.assertEqual(set(program.functions), {ENTRY, READER})
        public = program.functions[ENTRY]
        self.assertEqual(public["parameters"], [("value", "readbuf")])
        self.assertEqual(public["result"], "u64")
        self.assertEqual(public["effects"], ["read", "trap"])
        self.assertEqual(public["blocks"]["start"]["lines"], [
            "value_length:usize = buffer.len(value)",
            'extent:usize = const() {"value":32}',
            "shape_valid:bool = compare.eq(value_length,extent)",
            "branch shape_valid interval_seconds(value) invalid()",
        ])
        self.assertEqual(public["blocks"]["invalid"]["lines"], [
            'invalid_errno:u64 = const() {"value":18446744073709551594}', "ret(invalid_errno)",
        ])
        self.assertEqual(self.generic.WIDTHS["usize"], 64)
        self.assertNotIn("buffer.store", source)
        self.assertNotIn("mutbuf", source)
        counts = {"functions": len(program.functions),
                  "blocks": sum(len(fn["blocks"]) for fn in program.functions.values()),
                  "instructions": sum(len(block["lines"]) for fn in program.functions.values()
                                      for block in fn["blocks"].values())}
        self.assertEqual(counts, {"functions": 2, "blocks": 12, "instructions": 51})
        provider = self.files[PROVIDER].decode("ascii")
        reader = source[source.index("fn " + READER + "("):]
        old_reader = provider[provider.index("fn " + OLD_READER + "("):]
        self.assertEqual(reader.replace(READER, OLD_READER), old_reader)
        self.assertEqual(len(reader.encode("ascii")), 1224)
        self.assertEqual(hashlib.sha256(reader.encode("ascii")).hexdigest(),
                         "77bd1b4da1ca3091fa0b02f52d285cc05fa352a26ba0d54ffb64289449595cfc")
        self.assertEqual(hashlib.sha256(old_reader.encode("ascii")).hexdigest(),
                         "10dfeaf44cf7b796dfa67020c57e410d8a5662f2abaa0452bf52b99f8b8874ac")
        author = self.files[AUTHOR].decode("ascii")
        marker = "PUBLIC_SOURCE = " + "'" * 3
        self.assertEqual(author.count(marker), 1)
        public_literal = author.split(marker, 1)[1].split("'" * 3 + "\n", 1)[0]
        header = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" + ENTRY + ")\n"
        self.assertEqual(source, header + public_literal + reader)
        self.assertIn(PINS[C_LOCK][1], author)
        self.assertEqual(abi["source_identity"],
                         {"bytes": PINS[SOURCE][0], "sha256": PINS[SOURCE][1],
                          "git_blob": PINS[SOURCE][2]})
        self.assertEqual(abi["authorship"]["counts"], counts)
        self.assertEqual(abi["authorship"]["provider_identity"],
                         {"bytes": PINS[PROVIDER][0], "sha256": PINS[PROVIDER][1],
                          "git_blob": PINS[PROVIDER][2]})
        self.assertTrue(abi["authorship"]["helper_inverse"][OLD_READER]["full_inverse_equal"])
        self.assertEqual(abi["authorship"]["unchanged_helpers_after_name_inverse"], 1)
        self.assertEqual(abi["exports"], [{
            "effect_mask": 10, "effects": ["read", "trap"], "metadata_contract": 1,
            "name": ENTRY, "parameter_codes": [6], "parameters": ["value:readbuf"],
            "result": "u64", "result_code": 1, "scalar_register_words": 2,
        }])
        self.assertEqual(abi["import_count"], 0)
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["export_count"], 1)
        self.assertEqual(abi["itimerspec64"]["exact_bytes"], 32)
        self.assertEqual(abi["itimerspec64"]["c_alignment"], 8)
        self.assertEqual(abi["itimerspec64"]["hia_alignment_required"], 1)
        self.assertEqual(abi["itimerspec64"]["fields"], {
            "it_interval.tv_sec": [0, 8], "it_interval.tv_nsec": [8, 8],
            "it_value.tv_sec": [16, 8], "it_value.tv_nsec": [24, 8],
        })
        self.assertEqual(abi["c_abi"]["ctypes_parameters"], ["c_void_p"])
        self.assertEqual(abi["c_abi"]["ctypes_result"], "c_bool")
        self.assertEqual(abi["c_abi"]["result"], "bool")
        self.assertTrue(abi["c_abi"]["genuine_bool_kept_separate_from_hia_u64"])
        self.assertTrue(abi["returns"]["hia_observed_result_must_not_be_masked"])
        self.assertEqual(abi["returns"]["errno_u64"]["EINVAL"], str(EINVAL))
        self.assertFalse(abi["semantics"]["strict_or_settod_limit_applied"])
        self.assertTrue(abi["semantics"]["zero_pair_is_valid"])
        self.assertTrue(abi["semantics"]["max_signed_seconds_with_canonical_nsec_is_valid"])
        self.assertTrue(abi["source_only"])
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        lock = json.loads(self.files[C_LOCK])
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(lock["repository"], "gregkh/linux")
        self.assertEqual(abi["linux_reference"]["lock"], C_LOCK)
        self.assertEqual(lock["translation_unit"]["sha256"], PINS[C_SOURCE][1])
        self.assertEqual(lock["translation_unit"]["git_blob"], PINS[C_SOURCE][2])
        self.assertIn(
            "bool oracle_itimerspec64_valid(const struct itimerspec64 *its)\n"
            "{\n\treturn itimerspec64_valid(its);\n}",
            self.files[C_SOURCE].decode("ascii"),
        )

    def test_hand_vectors_models_and_actual_hia_text(self):
        self.assertEqual(len(HAND_VECTORS), 32)
        seen_load_counts = set()
        for label, values, expected, loads in HAND_VECTORS:
            with self.subTest(label=label):
                row = self.catalog.case("hand-" + label, *values, offset=3, tail=5)
                independently_decoded = decode_words(encode_words(values))
                self.assertEqual(int(expected_validity(independently_decoded)), expected)
                self.assertEqual(expected_reads(independently_decoded), list(range(loads)))
                outcome = self.check_model(row)
                self.assertEqual(outcome["return_u64"], expected)
                self.assertIs(outcome["original_c_return"], bool(expected))
                self.observe_owner(row, "hand", expected=expected, reads=list(range(loads)))
                seen_load_counts.add(loads)
        self.assertEqual(seen_load_counts, {8, 16, 24, 32})


    def test_refused_resident_shapes_do_not_read_or_change_any_owner_byte(self):
        self.assertEqual(len(REFUSED_RESIDENT_LENGTHS), 44)
        for length in REFUSED_RESIDENT_LENGTHS:
            with self.subTest(length=length):
                row = self.catalog.case("resident-refused-%d" % length, -1, -1, -1, -1,
                                        view_length=length, offset=3, tail=5)
                expected = self.check_model(row, group="refused-resident")
                self.assertEqual(expected["return_u64"], EINVAL)
                self.assertFalse(expected["original_c_admitted"])
                self.observe_owner(row, "refused-resident", expected=EINVAL, reads=[])

    def test_raw_null_metadata_model_and_representable_no_read_views(self):
        self.assertEqual(sys.maxsize, S64_MAX, "this fixed source-VM count requires a 64-bit Python")
        self.assertEqual(tuple(row["lengths"][0] for row in self.raw), EXPECTED_RAW_LENGTHS)
        self.assertEqual(len(self.raw), 48)
        skipped = []
        source_calls = 0
        for row in self.raw:
            with self.subTest(label=row["id"]):
                before = deepcopy(row)
                self.assertEqual(row["roots_hex"], [])
                self.assertEqual(row["views"], [])
                self.assertIs(row["null_pointer"], True)
                self.assertIs(row["no_access"], True)
                length = row["lengths"][0]
                self.assertNotEqual(length, 32)
                outcome = self.catalog.raw_result(row)
                self.assertEqual(outcome, {
                    "return_u64": EINVAL, "admitted": False,
                    "original_c_admitted": False, "original_c_return": None,
                    "roots_after_hex": [],
                })
                self.assertIs(type(outcome["return_u64"]), int)
                self.assertIs(outcome["admitted"], False)
                self.assertIs(outcome["original_c_admitted"], False)
                self.assertEqual(row, before)
                self.assertEqual(self.catalog.admission(length),
                                 {"admitted": False, "required_bytes": 32, "return_u64": EINVAL})
                INDEPENDENT_MODEL_CHECKS["raw-metadata"] += 1
                if length <= sys.maxsize:
                    view = self.NoReadView(length)
                    self.observe(row["id"], "raw-metadata-no-read", self.source, view, EINVAL, [])
                    source_calls += 1
                else:
                    skipped.append(length)
        self.assertEqual(source_calls, 44)
        self.assertEqual(skipped, [SIGN, SIGN + 32, U64 - 1, U64])
        DETAILS["raw_metadata_model_and_shape_only"] = [str(value) for value in skipped]
        DETAILS["raw_no_read_representation"] = (
            "Python NoReadView metadata, not a native NULL pointer or protected mapping"
        )
        with self.assertRaises(ValueError):
            self.catalog.model(self.raw[0])

    def test_fixture_domains_and_full_length_null_are_refused(self):
        base = self.catalog.case("invalid-fixture-control", offset=3, tail=5)
        changes = (
            lambda row: row.update(entry="other_entry"),
            lambda row: row.update(null_pointer=True),
            lambda row: row.update(roots_hex=[]),
            lambda row: row.update(roots_hex=row["roots_hex"] * 2),
            lambda row: row["roots_hex"].__setitem__(0, row["roots_hex"][0].upper()),
            lambda row: row["views"][0].update(root=True),
            lambda row: row["views"][0].update(root=1),
            lambda row: row["views"][0].update(offset=-1),
            lambda row: row["views"][0].update(offset=999),
            lambda row: row["views"][0].update(length=U64),
            lambda row: row["views"][0].update(extra=0),
        )
        for index, change in enumerate(changes):
            with self.subTest(resident_change=index):
                malformed = deepcopy(base)
                change(malformed)
                with self.assertRaises(ValueError):
                    self.catalog.model(malformed)
        with self.assertRaises(ValueError):
            self.catalog.model(base, before_roots_hex=[])
        with self.assertRaises(ValueError):
            self.catalog.model(base, variant="unknown-incorrect-implementation")
        for length in (32, -1, U64 + 1, True):
            malformed = deepcopy(self.raw[0])
            malformed["lengths"] = [length]
            with self.subTest(raw_length=length):
                with self.assertRaises(ValueError):
                    self.catalog.raw_result(malformed)
        for changes in ({"no_access": False}, {"null_pointer": False},
                        {"roots_hex": [""]}, {"views": [{"root": 0, "offset": 0, "length": 0}]}):
            malformed = deepcopy(self.raw[0])
            malformed.update(changes)
            with self.assertRaises(ValueError):
                self.catalog.raw_result(malformed)
        for values in ((0, 0, 0), (0, 0, 0, 0, 0), (True, 0, 0, 0),
                       (U64 + 1, 0, 0, 0), (-SIGN - 1, 0, 0, 0)):
            with self.assertRaises(ValueError):
                self.catalog.words(values)
        for kwargs in ({"view_length": -1}, {"view_length": 65537}, {"offset": 65},
                       {"tail": 65}, {"fill": 256}, {"fill": True}):
            with self.assertRaises(ValueError):
                self.catalog.case("invalid-builder", **kwargs)
        with self.assertRaises(ValueError):
            self.catalog.case("")
        self.assertEqual(self.catalog.admission(32),
                         {"admitted": True, "required_bytes": 32, "return_u64": None})

    def test_complete_catalog_models_against_independent_bytes(self):
        groups = (("ordinary", self.ordinary, 7584, 7540),
                  ("protected-model", self.protected, 48, 4),
                  ("retained-model", self.retained, 12, 11))
        identifiers = set()
        details = {}
        for name, rows, expected_count, expected_c_admitted in groups:
            self.assertEqual(len(rows), expected_count)
            admitted = false_c_results = 0
            for row in rows:
                with self.subTest(group=name, label=row["id"]):
                    self.assertNotIn(row["id"], identifiers)
                    identifiers.add(row["id"])
                    expected = self.check_model(row, group=name)
                    admitted += int(expected["original_c_admitted"])
                    false_c_results += int(expected["original_c_return"] is False)
            self.assertEqual(admitted, expected_c_admitted)
            self.assertGreater(false_c_results, 0)
            details[name] = {"independently_checked_rows": len(rows),
                             "original_C_admitted_model_rows": admitted,
                             "original_C_false_model_rows": false_c_results}
        self.assertEqual(Counter(row["id"].split("-", 1)[0] for row in self.ordinary),
                         {"pair": 4900, "bit": 512, "byte": 2048, "unaligned": 80, "refused": 44})
        for row in self.protected:
            self.assertIs(row["protected"], True)
            self.assertIs(row["readonly_mapping_required"], True)
            self.assertEqual(row["views"][0]["offset"], 0)
        DETAILS["catalog_model_checks"] = details
        DETAILS["protected_rows_scope"] = (
            "Fixture/model checks only; no mmap, guard page, child, or physical readonly test"
        )


    def test_unaligned_views_compare_complete_owners_and_canaries(self):
        rows = [row for row in self.ordinary if row["id"].startswith("unaligned-")]
        self.assertEqual(len(rows), 80)
        self.assertEqual({row["views"][0]["offset"] for row in rows}, set(range(8)))
        tails = set()
        for row in rows:
            with self.subTest(label=row["id"]):
                before = bytes.fromhex(row["roots_hex"][0])
                start = row["views"][0]["offset"]
                tail = len(before) - start - 32
                tails.add(tail)
                self.assertEqual(before[:start], bytes([0xA7]) * start)
                self.assertEqual(before[start + 32:], bytes([0xA7]) * tail)
                self.observe_owner(row, "unaligned-owner")
                self.assertEqual(bytes.fromhex(row["roots_hex"][0]), before)
        self.assertEqual(tails, {0, 1, 7, 8, 17})

    def test_retained_owners_apply_only_separate_explicit_caller_updates(self):
        self.assertEqual(len(self.retained), 12)
        seed = bytes([0xA7]) * 7 + bytes(32) + bytes([0xA7]) * 9
        text_owner = bytearray(seed)
        model_owner = bytearray(seed)
        self.assertIsNot(text_owner, model_owner)
        text_identity, model_identity = id(text_owner), id(model_owner)
        expected_returns = (1, 0, 1, 0, 1, EINVAL, 1, 1, 0, 1, 1, 0)
        expected_loads = (32, 16, 32, 24, 32, 0, 32, 32, 32, 32, 32, 8)
        assignments = 0
        for step, row in enumerate(self.retained):
            with self.subTest(step=step):
                self.assertEqual(row["retained_step"], step)
                self.assertEqual(row["retained_group"], "itimerspec-readonly-owner")
                self.assertEqual(row["views"][0]["offset"], 7)
                for update in row["caller_updates"]:
                    self.assertEqual(set(update), {"root", "offset", "data_hex"})
                    self.assertEqual(update["root"], 0)
                    offset = update["offset"]
                    raw = bytes.fromhex(update["data_hex"])
                    self.assertEqual(raw.hex(), update["data_hex"])
                    self.assertGreaterEqual(offset, 0)
                    self.assertLessEqual(offset + len(raw), len(text_owner))
                    # Each side starts with its own previous-after bytes.
                    for owner in (text_owner, model_owner):
                        owner[offset:offset + len(raw)] = raw
                    assignments += 1
                self.assertEqual(id(text_owner), text_identity)
                self.assertEqual(id(model_owner), model_identity)
                self.assertIsNot(text_owner, model_owner)
                self.assertEqual([text_owner.hex()], row["roots_hex"])
                self.assertEqual([model_owner.hex()], row["roots_hex"])
                model_before = [model_owner.hex()]
                expected = self.check_model(row, before_roots_hex=model_before, group="retained-side")
                self.assertEqual(expected["return_u64"], expected_returns[step])
                record = self.observe_owner(row, "retained-owner", owner=text_owner,
                                            expected=expected_returns[step],
                                            reads=list(range(expected_loads[step])))
                record["retained_step"] = step
                record["caller_updates"] = deepcopy(row["caller_updates"])
                self.assertEqual([model_owner.hex()], model_before)
                self.assertEqual([text_owner.hex()], model_before)
                self.assertEqual(expected["roots_after_hex"], model_before)
        self.assertEqual(assignments, 10)
        self.assertEqual(text_owner[:3], b"\x10\x20\x30")
        self.assertEqual(text_owner[-2:], b"\x40\x50")
        DETAILS["retained_source_scope"] = {
            "steps": 12, "transitions": 11, "caller_update_assignments": assignments,
            "distinct_text_and_model_owner_objects": True,
            "same_owner_objects_through_steps": True,
            "compiled_C_owner_or_address_observation": False,
        }

    def test_retained_model_uses_supplied_actual_side_bytes(self):
        row = self.catalog.case("stale-valid-row", offset=7, tail=9)
        changed = bytearray.fromhex(row["roots_hex"][0])
        changed[7 + 7] = 0x80
        changed[0] ^= 1
        changed[-1] ^= 0x80
        override = [changed.hex()]
        self.assertNotEqual(override, row["roots_hex"])
        outcome = self.check_model(row, before_roots_hex=override, group="side-override")
        self.assertEqual(outcome["return_u64"], 0)
        self.assertIs(outcome["original_c_return"], False)
        self.assertEqual(outcome["roots_after_hex"], override)
        self.assertEqual(self.check_model(row, group="side-override")["return_u64"], 1)
        invalid_row = self.catalog.case("stale-invalid-row", -1, 0, 0, 0, offset=7, tail=9)
        corrected = bytearray.fromhex(invalid_row["roots_hex"][0])
        corrected[7:39] = bytes(32)
        outcome = self.check_model(invalid_row, before_roots_hex=[corrected.hex()], group="side-override")
        self.assertEqual(outcome["return_u64"], 1)
        self.assertIs(outcome["original_c_return"], True)
        refused = deepcopy(invalid_row)
        refused["views"][0]["length"] = 31
        outcome = self.check_model(refused, before_roots_hex=[corrected.hex()], group="side-override")
        self.assertEqual(outcome["return_u64"], EINVAL)
        self.assertIsNone(outcome["original_c_return"])

    def test_twelve_wrong_implementations_keep_safe_full_width_witnesses(self):
        self.assertEqual(tuple(name for name, _, _ in self.wrong), EXPECTED_VARIANTS)
        self.assertEqual(tuple(self.catalog.VARIANT_NAMES), EXPECTED_VARIANTS)
        original = self.HiaText(self.source)
        helper = self.source[self.source.index("fn " + READER + "("):]
        # Correct and incorrect results are hand-set, never copied from model().
        expected_pairs = {
            "ignores-interval-seconds": (0, 1),
            "ignores-interval-nanoseconds": (0, 1),
            "ignores-value-seconds": (0, 1),
            "ignores-value-nanoseconds": (0, 1),
            "nanoseconds-inclusive": (0, 1),
            "nanoseconds-low32": (0, 1),
            "uses-strict-seconds": (1, 0),
            "uses-settod-seconds": (1, 0),
            "true-returns-zero": (1, 0),
            "false-returns-true": (0, 1),
            "true-returns-wide": (1, 4_294_967_297),
            "accepts-oversize": (EINVAL, 1),
        }
        wrong_hashes = set()
        for name, changed, witness in self.wrong:
            with self.subTest(variant=name):
                self.assertNotEqual(changed, self.source)
                digest = hashlib.sha256(changed.encode("ascii")).hexdigest()
                self.assertNotIn(digest, wrong_hashes)
                wrong_hashes.add(digest)
                mutated = self.HiaText(changed)
                self.assertEqual(mutated.exports, original.exports)
                self.assertEqual(set(mutated.functions), set(original.functions))
                for function in original.functions:
                    self.assertEqual(set(mutated.functions[function]["blocks"]),
                                     set(original.functions[function]["blocks"]))
                self.assertEqual(changed[changed.index("fn " + READER + "("):], helper)
                self.assertNotIn("buffer.store", changed)
                self.assertEqual(len(witness["roots_hex"]), 1)
                self.assertEqual(witness["views"], [
                    {"root": 0, "offset": 0, "length": 33 if name == "accepts-oversize" else 32},
                ])
                self.assertEqual(len(bytes.fromhex(witness["roots_hex"][0])),
                                 witness["views"][0]["length"])
                correct_word, wrong_word = expected_pairs[name]
                correct = self.check_model(witness, group="wrong-correct")
                self.assertEqual(correct["return_u64"], correct_word)
                expected_wrong = dict(correct)
                expected_wrong["return_u64"] = wrong_word
                predicted = self.catalog.incorrect_outcome(name, witness)
                direct_predicted = self.catalog.model(witness, variant=name)
                INDEPENDENT_MODEL_CHECKS["wrong-prediction"] += 2
                self.assertEqual(predicted, expected_wrong)
                self.assertEqual(direct_predicted, expected_wrong)
                self.assertIs(type(predicted["return_u64"]), int)
                if correct["original_c_admitted"]:
                    self.assertIs(type(predicted["original_c_return"]), bool)
                    self.assertIs(predicted["original_c_return"], correct["original_c_return"])
                else:
                    self.assertIsNone(predicted["original_c_return"])
                if name == "nanoseconds-low32":
                    reads = list(range(12)) + list(range(16, 28))
                elif name in {"uses-strict-seconds", "uses-settod-seconds", "false-returns-true"}:
                    reads = list(range(8))
                else:
                    reads = list(range(32))
                record = self.observe_owner(witness, "wrong-implementation", source=changed,
                                            expected=wrong_word, reads=reads)
                record["variant"] = name
                record["correct_return_u64_decimal"] = str(correct_word)
                self.assertNotEqual(record["return_u64_decimal"], str(correct_word))
                if name == "true-returns-wide":
                    self.assertEqual(wrong_word & 0xFFFFFFFF, correct_word)
                    self.assertNotEqual(wrong_word, correct_word)
                if name == "accepts-oversize":
                    self.assertFalse(correct["original_c_admitted"])
                    self.assertFalse(predicted["admitted"])
        self.assertEqual(len(wrong_hashes), 12)

    def test_future_plan_is_only_a_model_projection(self):
        plan = self.catalog.plan(self.source)
        groups = {
            "ordinary_correct": self.ordinary, "retained": self.retained,
            "protected": self.protected, "raw": self.raw,
            "incorrect": [witness for _, _, witness in self.wrong],
        }
        expected_counts = {"ordinary_correct": 7584, "retained": 12,
                           "protected": 48, "raw": 48, "incorrect": 12}
        expected_c_counts = {"ordinary_correct": 7540, "retained": 11,
                             "protected": 4, "raw": 0, "incorrect": 11}
        self.assertEqual(plan["schema"], "heptakernel.linux-itimerspec64-valid-v1.case-plan.v1")
        self.assertEqual(plan["status"], "MODEL_PLAN_ONLY")
        self.assertEqual(set(plan["groups"]), set(groups))
        for name, rows in groups.items():
            canonical = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("ascii")
            self.assertEqual(plan["groups"][name],
                             {"rows": expected_counts[name], "sha256": hashlib.sha256(canonical).hexdigest()})
            admitted = 0 if name == "raw" else sum(row["views"][0]["length"] == 32 for row in rows)
            self.assertEqual(admitted, expected_c_counts[name])
        self.assertEqual(plan["planned_HIA_calls"], 7704)
        self.assertEqual(plan["planned_original_C_calls"], 7566)
        self.assertEqual(plan["planned_modules"], 13)
        self.assertEqual(plan["planned_HIA_compiler_processes"], 39)
        self.assertEqual(plan["planned_prelinks"], 13)
        self.assertEqual(plan["retained_transitions"], 11)
        self.assertEqual(plan["caller_update_assignments"], 10)
        self.assertIn("not native observations", plan["execution_claim"])
        DETAILS["unexecuted_native_plan"] = plan



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if args.report:
        report_path = args.report.resolve()
        if report_path == ROOT or ROOT in report_path.parents:
            parser.error("write the report outside the frozen project root")
    self_before = Path(__file__).read_bytes()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ItimerspecCasesTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    groups = dict(Counter(row["group"] for row in OBSERVATIONS))
    expected_groups = {
        "hand": 32, "refused-resident": 44, "raw-metadata-no-read": 44,
        "unaligned-owner": 80, "retained-owner": 12, "wrong-implementation": 12,
    }
    source_errors = []
    for relative in PINS:
        try:
            pinned_bytes(relative)
        except (OSError, AssertionError) as error:
            source_errors.append({"path": relative, "error": str(error)})
    self_equal = Path(__file__).read_bytes() == self_before
    completed = sum(row["returned"] for row in OBSERVATIONS)
    checked = sum(row["checks_passed"] for row in OBSERVATIONS)
    owner_rows = [row for row in OBSERVATIONS if "owner_comparison_passed" in row]
    owner_comparisons = sum(row["owner_comparison_passed"] for row in owner_rows)
    counts_agree = groups == expected_groups and len(OBSERVATIONS) == MAX_VM_INVOCATIONS
    passed = (result.wasSuccessful() and counts_agree and completed == checked == MAX_VM_INVOCATIONS
              and not source_errors and self_equal and owner_comparisons == len(owner_rows))
    function_calls = Counter()
    operations = Counter()
    for row in OBSERVATIONS:
        function_calls.update(row["function_calls"])
        operations.update(row["operations"])
    report = {
        "schema": "heptakernel.native-linux-itimerspec64-valid-v1-cases-source-tests.v1",
        "status": "PASS" if passed else "FAIL",
        "scope": "NEW_FOCUSED_MODELS_AND_BOUNDED_ORDINARY_HIA_TEXT_INTERPRETATION",
        "tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
        "old_test_suite_invocations": 0,
        "source_inputs": getattr(ItimerspecCasesTests, "inputs", {}),
        "test_source": identity(self_before),
        "pinned_source_bytes_and_modes_after_equal": not source_errors,
        "test_source_bytes_after_equal": self_equal,
        "postrun_source_errors": source_errors,
        "independent_model_checks": dict(INDEPENDENT_MODEL_CHECKS),
        "source_VM": {
            "actual_top_level_invocations": len(OBSERVATIONS),
            "actual_returned_invocations": completed,
            "actual_checked_invocations": checked,
            "actual_groups": groups,
            "prepared_expected_groups": expected_groups,
            "invocation_count_gate": counts_agree,
            "actual_source_IR_steps": sum(row["source_IR_steps"] for row in OBSERVATIONS),
            "actual_byte_loads": sum(row["byte_loads"] for row in OBSERVATIONS),
            "actual_byte_stores": sum(row["byte_stores"] for row in OBSERVATIONS),
            "actual_function_calls": dict(function_calls),
            "actual_operations": dict(operations),
            "complete_owner_comparisons": owner_comparisons,
            "prepared_maximum_top_level_invocations": MAX_VM_INVOCATIONS,
            "checked_IR_step_bound_per_invocation": MAX_VM_STEPS_PER_INVOCATION,
            "scope": "Pinned generic Python source interpreter; no machine code or native pointer",
            "observations": OBSERVATIONS,
        },
        "details": DETAILS,
        "execution": {
            "HIA_compiler_processes": 0, "C_compiler_processes": 0,
            "decoder_processes": 0, "original_C_library_loads": 0, "HIA_library_loads": 0,
            "original_C_target_calls": 0, "HIA_native_calls": 0,
            "protected_native_children": 0, "guest_executions": 0,
        },
        "full_linux_acceptance": "HOLD", "default_runtime_integrated": False,
    }
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({
        "status": report["status"], "tests": result.testsRun,
        "source_VM_top_level_invocations": len(OBSERVATIONS),
        "source_VM_returned_invocations": completed,
        "source_VM_checked_invocations": checked,
        "source_VM_groups": groups, "old_test_suite_invocations": 0,
        "original_C_target_calls": 0, "HIA_native_calls": 0,
    }, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
