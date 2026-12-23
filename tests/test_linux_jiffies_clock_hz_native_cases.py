#!/usr/bin/env python3
"""Pure data/ABI controls for an unexecuted ordinary native corpus adapter."""
from __future__ import annotations
import ast
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import linux_jiffies_clock_hz_native_cases as adapter
import linux_jiffies_clock_hz_v1_cases as source_cases
import linux_jiffies_clock_hz_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
ABI_REL = "compatibility/native-linux-jiffies-clock-hz-v1-abi.json"
LOCK_REL = "compatibility/native-linux-jiffies-clock-hz-v1-linux-source-lock.json"
AUTHOR_REL = "tools/author_linux_jiffies_clock_hz_v1.py"
SOURCE_REL = "src/linux_jiffies_clock_hz_v1.hepta"
ADAPTER_REL = "tests/linux_jiffies_clock_hz_native_cases.py"
FIXTURE_REL = "tests/fixtures/linux_jiffies_clock_hz_native_adapter"
GOLDEN_REL = "tests/fixtures/linux_jiffies_clock_hz_v1/literal_goldens.py.txt"
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
FROZEN_INPUTS = tuple(json.loads("[{\"path\":\"src/linux_jiffies_clock_hz_v1.hepta\",\"bytes\":19651,\"sha256\":\"f7be9608c30dd8e98764c47b40f02424d59005ffcf0b5fc739bd898e433886bd\",\"git_blob\":\"b6f2cb722ae43451b29f73c9b4bd9fd2fecebeef\",\"mode\":420},{\"path\":\"tools/author_linux_jiffies_clock_hz_v1.py\",\"bytes\":77345,\"sha256\":\"741139a76684d3afbc12a760f8e0c93d6495b6a65ef4b1df2eff0a21b8d88cc5\",\"git_blob\":\"5349bf06c305745dbcdb13db04a340007ae9c7cf\",\"mode\":420},{\"path\":\"compatibility/native-linux-jiffies-clock-hz-v1-abi.json\",\"bytes\":4947,\"sha256\":\"9dabf6fe6d267b00e37c3c2fe353ed7dc309726aefc681a3ca8bf54e9301d678\",\"git_blob\":\"c23576186d244f0e086aa3dcc79b30740203277c\",\"mode\":420},{\"path\":\"compatibility/native-linux-jiffies-clock-hz-v1-linux-source-lock.json\",\"bytes\":18958,\"sha256\":\"3b1f1e17ac4c71638e51a7caf037481d9ac4a7c349167a54c679a2f50fe38110\",\"git_blob\":\"58e1e717301cf3fefc0771e589f6a103ff9c7bc9\",\"mode\":420},{\"path\":\"tests/linux_jiffies_clock_hz_v1_reference.py\",\"bytes\":3318,\"sha256\":\"cc32b3107e031688af3a629d01383625669d1f7353ed7d8cf313e6edd1a3de54\",\"git_blob\":\"a74f7809dc308604bc567a77df870e22e8b338d4\",\"mode\":420},{\"path\":\"tests/linux_jiffies_clock_hz_v1_cases.py\",\"bytes\":3457,\"sha256\":\"436034565d1d95955cc5e210a8a68f83feaa56b099cea9ffd150f63e564e5357\",\"git_blob\":\"5191c41cbeeaac23aeb15769dfb7ade844decbc2\",\"mode\":420},{\"path\":\"tests/linux_jiffies_clock_hz_v1_text.py\",\"bytes\":18785,\"sha256\":\"469503984eb657466e20474b44cd4ddd390302cf62e3ad872fb6f3d6c75c0ca5\",\"git_blob\":\"30b51f2344a8b4601c23b31e61ad65331d4f50d6\",\"mode\":420},{\"path\":\"tests/test_linux_jiffies_clock_hz_v1.py\",\"bytes\":51541,\"sha256\":\"74f0a1b5ce844fb679cd9af68fea3592bbe93c596e14bcdc4d6c136b71e6bdcb\",\"git_blob\":\"eda1c078991de625da6c63e9b67da0cbed9feba7\",\"mode\":420},{\"path\":\"tests/fixtures/linux_jiffies_clock_hz_v1/literal_goldens.py.txt\",\"bytes\":8823,\"sha256\":\"024b0bfe2b180250327f6dc9dd90b6e4544e43e3220a3a940c9ff53c3cc3f9a1\",\"git_blob\":\"ebc2df5628b152ec77f27af210902c26071b873d\",\"mode\":420},{\"path\":\"tests/fixtures/linux_jiffies_clock_hz_v1/profile_goldens.py.txt\",\"bytes\":1217,\"sha256\":\"0d35047859f25c11c98141d5aa92a1cf15b26edb13a27d22589722eec6267c05\",\"git_blob\":\"22f2c40488c83e0c1f4340b67df0e51b03c2bbd6\",\"mode\":420},{\"path\":\"tests/fixtures/linux_jiffies_clock_hz_v1/whole-parent-inverse.json\",\"bytes\":202229,\"sha256\":\"7001461f6d7093827ce784a644d4736eddc7a58dafc363338d4f6d3830e30379\",\"git_blob\":\"6dd6290dc31007d06b2f7471d6c54ed803225a68\",\"mode\":420},{\"path\":\"tests/fixtures/linux_jiffies_clock_hz_native_adapter/linux_units_to_jiffies_hz_native_cases.py.txt\",\"bytes\":12105,\"sha256\":\"438e90b1fb93f73938fe1a3b782ca66d8493785b7c5b8881f4c40af7122262ae\",\"git_blob\":\"646ac97304a1ff80a143f6fb3079859856252310\",\"mode\":420},{\"path\":\"tests/fixtures/linux_jiffies_clock_hz_native_adapter/test_linux_units_to_jiffies_hz_native_cases.py.txt\",\"bytes\":35612,\"sha256\":\"3339dbec4d69d28d5cda51ecced82b0d29d02695b62b8a2a10c4216ece225288\",\"git_blob\":\"ec2d473fbd8a655fccc18dc10a88550e31e0d9bd\",\"mode\":420},{\"path\":\"tests/fixtures/linux_jiffies_clock_hz_native_adapter/linux_time64_native.shared20.py.txt\",\"bytes\":53257,\"sha256\":\"806510aef04ce0c3ee8dbf9a5e512082469cf4b7e7a62eba5e51ceaaa1ec7039\",\"git_blob\":\"c82c3ba15a0fe62bd56cff6acc44f408b4a77cbe\",\"mode\":420},{\"path\":\"tests/fixtures/linux_jiffies_clock_hz_native_adapter/adapter-whole-inverse.json\",\"bytes\":21819,\"sha256\":\"925785a3df3e79af88c3ad61ce0df6c88629f709c66c51831d7ec270c36fd65b\",\"git_blob\":\"74b30dac5b8fff42159d44d150f6585024cae878\",\"mode\":420}]"))


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def read_frozen(pin):
    path = ROOT / pin["path"]
    before = path.lstat()
    if (path.resolve(strict=True) != path or not stat.S_ISREG(before.st_mode) or
            before.st_nlink != 1):
        raise ValueError("canonical regular input")
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    if any(getattr(before, key) != getattr(after, key) for key in fields):
        raise ValueError("input changed during read")
    if (len(raw), git_blob(raw), stat.S_IMODE(before.st_mode)) != (
            pin["bytes"], pin["git_blob"], pin["mode"]):
        raise ValueError("complete frozen input identity")
    return raw


def json_assignment(raw, name):
    """Read only a literal json.loads assignment; never import an author."""
    tree = ast.parse(raw)
    found = [node.value for node in tree.body
             if isinstance(node, ast.Assign) and len(node.targets) == 1 and
             isinstance(node.targets[0], ast.Name) and node.targets[0].id == name]
    if len(found) != 1:
        raise ValueError("unique author data assignment")
    call = found[0]
    if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute) or
            not isinstance(call.func.value, ast.Name) or call.func.value.id != "json" or
            call.func.attr != "loads" or len(call.args) != 1 or call.keywords):
        raise ValueError("literal JSON source data only")
    value = ast.literal_eval(call.args[0])
    if type(value) is not str:
        raise ValueError("literal JSON string")
    return json.loads(value)


def literal_assignment(raw, name):
    tree = ast.parse(raw)
    values = [node.value for node in tree.body
              if isinstance(node, ast.Assign) and len(node.targets) == 1 and
              isinstance(node.targets[0], ast.Name) and node.targets[0].id == name]
    if len(values) != 1:
        raise ValueError("unique literal assignment")
    return ast.literal_eval(values[0])


def literal_goldens():
    tree = ast.parse((ROOT / GOLDEN_REL).read_bytes())
    if (len(tree.body) != 1 or not isinstance(tree.body[0], ast.Assign) or
            len(tree.body[0].targets) != 1 or
            not isinstance(tree.body[0].targets[0], ast.Name) or
            tree.body[0].targets[0].id != "GOLDENS"):
        raise ValueError("literal-only fixture")
    rows = ast.literal_eval(tree.body[0].value)
    if type(rows) is not tuple or any(type(row) is not tuple or len(row) != 7 for row in rows):
        raise ValueError("complete literal rows")
    return rows


def case_row(name, entry, ticks, hz, length=8):
    return {"id": name, "entry": entry, "output_index": 2,
            "args": (ticks, hz, bytearray((53 + 43 * index) & 255
                                        for index in range(length)))}


def guard(index, side, length):
    return bytes((101 + index * 19 + side * 73 + offset * 31) & 255
                 for offset in range(length))


def synthetic_observation(case, offset):
    """Pure bytes only: no pointer, allocation address or native-call claim."""
    result, final_args = adapter.expected(case)
    original = bytes(case["args"][2])
    prefix, suffix = guard(2, 0, 32 + offset), guard(2, 1, 32)
    return {
        "kind": "synthetic-adapter-data",
        "id": case["id"], "entry": case["entry"], "offset": offset,
        "arguments": tuple(case["args"][:2]), "result": result,
        "output_index": 2, "output_length": len(original),
        "view_offset": len(prefix),
        "before": (prefix + original + suffix).hex(),
        "after": (prefix + bytes(final_args[2]) + suffix).hex(),
        "machine_calls": 0,
    }


class JiffiesClockNativeCasesControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.originals = source_cases.cases()
        cls.rows = adapter.selected_cases()

    def check_synthetic(self, case, item, offset):
        self.assertEqual(item["kind"], "synthetic-adapter-data")
        self.assertEqual((item["id"], item["entry"]), (case["id"], case["entry"]))
        self.assertIs(type(item["offset"]), int)
        self.assertTrue(0 <= item["offset"] <= 7)
        self.assertEqual(item["offset"], offset)
        self.assertIs(type(item["arguments"]), tuple)
        self.assertTrue(all(type(value) is int and 0 <= value <= MASK
                            for value in item["arguments"]))
        self.assertEqual(item["arguments"], tuple(case["args"][:2]))
        self.assertEqual((item["output_index"], item["output_length"]),
                         (2, len(case["args"][2])))
        prefix, suffix = guard(2, 0, 32 + offset), guard(2, 1, 32)
        self.assertEqual(item["view_offset"], len(prefix))
        status, output = reference.expected_bytes(
            case["entry"], *case["args"][:2], len(case["args"][2]))
        final = bytes(case["args"][2]) if output is None else output
        self.assertEqual(item["before"], (prefix + bytes(case["args"][2]) + suffix).hex())
        self.assertEqual(item["after"], (prefix + final + suffix).hex())
        self.assertIs(type(item["result"]), int)
        self.assertTrue(0 <= item["result"] <= MASK)
        self.assertEqual(item["result"], status)
        self.assertIs(type(item["machine_calls"]), int)
        self.assertEqual(item["machine_calls"], 0)

    def test_01_frozen_source_and_complete_abi_contract(self):
        self.assertEqual(len(FROZEN_INPUTS), 15)
        for pin in FROZEN_INPUTS:
            with self.subTest(path=pin["path"]):
                read_frozen(pin)
        abi = json.loads((ROOT / ABI_REL).read_bytes())
        locked = json.loads((ROOT / LOCK_REL).read_bytes())
        raw = (ROOT / SOURCE_REL).read_bytes()
        self.assertEqual(git_blob(raw), abi["source_identity"]["git_blob"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), abi["source_identity"]["sha256"])
        self.assertEqual(abi["source_counts"], {"functions": 6, "blocks": 35, "instructions": 253})
        self.assertEqual((abi["export_count"], abi["import_count"]), (4, 0))
        self.assertEqual(abi["imports"], [])
        self.assertEqual(tuple(record["name"] for record in abi["exports"]), adapter.EXPORTS)
        self.assertEqual(adapter.EXPORTS, reference.EXPORTS)
        widths = {reference.TIMESPEC: 16, reference.CLOCK: 8,
                  reference.REVERSE: 8, reference.CLOCK64: 8}
        self.assertEqual(reference.OUTPUT_BYTES, widths)
        self.assertEqual(abi["output_bytes_by_export"], widths)
        for record in abi["exports"]:
            self.assertEqual(record["parameter_codes"], [1, 1, 7])
            self.assertEqual(record["parameters"], ["u64", "u64", "mutbuf"])
            self.assertEqual(record["scalar_register_words"], 4)
            self.assertEqual(record["register_words"], 4)
            self.assertEqual((record["result"], record["result_code"]), ("u64", 1))
            self.assertEqual((record["effect_mask"], record["metadata_contract"]), (12, 1))
            self.assertEqual(record["output_bytes"], widths[record["name"]])
        self.assertEqual(abi["expected_object"]["metadata_bytes"], 32 + 320 * 4)
        self.assertEqual(abi["expected_object"]["metadata_bytes"], 1312)
        self.assertEqual(abi["linux_reference"],
                         {"commit": locked["commit"], "lock": LOCK_REL})
        self.assertEqual(abi["linux_commit"], locked["commit"])
        self.assertEqual(locked["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(abi["linux_source_lock"], LOCK_REL)
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertFalse(abi["default_runtime_integrated"])

    def test_02_all_original_case_fields_order_and_words_are_retained(self):
        self.assertEqual(len(self.originals), 53892)
        self.assertEqual(len(self.rows), len(self.originals))
        self.assertEqual(len({row["id"] for row in self.rows}), len(self.rows))
        self.assertEqual(len({id(row["args"][2]) for row in self.rows}), len(self.rows))
        original_fields = {"name", "function", "raw_value", "raw_hz", "output_length"}
        for index, (original, row) in enumerate(zip(self.originals, self.rows)):
            self.assertEqual({key: row[key] for key in original_fields}, vars(original))
            self.assertEqual(row["id"], original.name)
            self.assertEqual(row["entry"], original.function)
            self.assertEqual(row["output_index"], 2)
            self.assertEqual(row["origin"], "original-jiffies-clock-lp64-source-corpus")
            self.assertIs(type(row["args"]), tuple)
            self.assertEqual(row["args"][:2], (original.raw_value, original.raw_hz))
            self.assertTrue(all(type(value) is int and 0 <= value <= MASK
                                for value in row["args"][:2]))
            self.assertIs(type(row["args"][2]), bytearray)
            self.assertEqual(row["args"][2], bytearray(
                (53 + 17 * index + 43 * offset) & 255
                for offset in range(original.output_length)))
        self.assertEqual(Counter(row["entry"] for row in self.rows),
                         {entry: 13473 for entry in reference.EXPORTS})

    def test_03_complete_model_bridge_and_synthetic_roots(self):
        statuses = Counter()
        for index, row in enumerate(self.rows):
            before = (tuple(row["args"][:2]), bytes(row["args"][2]))
            result, final_args = adapter.expected(row)
            expected_status, expected_output = reference.expected_bytes(
                row["entry"], *row["args"][:2], len(row["args"][2]))
            self.assertEqual(result, expected_status)
            self.assertEqual(final_args[:2], row["args"][:2])
            self.assertIsNot(final_args[2], row["args"][2])
            self.assertEqual(bytes(final_args[2]), before[1] if expected_output is None
                             else expected_output)
            self.assertEqual((tuple(row["args"][:2]), bytes(row["args"][2])), before)
            if result == 0:
                required = reference.OUTPUT_BYTES[row["entry"]]
                self.assertEqual(len(final_args[2]), required)
                words = tuple(int.from_bytes(final_args[2][start:start + 8], "little")
                              for start in range(0, required, 8))
                self.assertTrue(all(0 <= word <= MASK for word in words))
                self.assertEqual(bytes(final_args[2]),
                                 b"".join(word.to_bytes(8, "little") for word in words))
                if row["entry"] == reference.TIMESPEC:
                    self.assertEqual(len(words), 2)
                    self.assertLess(words[1], 1000000000)
                else:
                    self.assertEqual(len(words), 1)
            item = synthetic_observation(row, index % 8)
            self.check_synthetic(row, item, index % 8)
            OBSERVATIONS.append(item)
            statuses[result] += 1
        self.assertEqual(statuses, {0: 53712, reference.INVALID: 180})

    def test_04_all_literal_goldens_at_eight_planned_offsets(self):
        goldens = literal_goldens()
        self.assertEqual(len(goldens), 112)
        self.assertEqual(len({row[0] for row in goldens}), 112)
        functions = {"timespec": reference.TIMESPEC, "clock": reference.CLOCK,
                     "reverse": reference.REVERSE, "clock64": reference.CLOCK64}
        for name, kind, value, hz, length, status, words in goldens:
            self.assertIn(kind, functions)
            entry = functions[kind]
            row = case_row("literal/" + name, entry, value, hz, length)
            actual, args = adapter.expected(row)
            self.assertEqual(actual, status)
            if status == 0:
                self.assertIs(type(words), tuple)
                self.assertEqual(bytes(args[2]),
                                 b"".join(word.to_bytes(8, "little") for word in words))
                self.assertEqual(len(args[2]), reference.OUTPUT_BYTES[entry])
            else:
                self.assertIsNone(words)
                self.assertEqual(args[2], row["args"][2])
            for offset in adapter.PLANNED_ALIGNMENTS:
                item = synthetic_observation(row, offset)
                self.check_synthetic(row, item, offset)
                GOLDEN_OBSERVATIONS.append(item)
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        self.assertEqual(len(self.rows) * len(adapter.PLANNED_ALIGNMENTS), 431136)
        self.assertEqual(sum(64 + offset + len(row["args"][2])
                             for row in self.rows for offset in adapter.PLANNED_ALIGNMENTS),
                         33804624)
        # Counts above describe a future campaign, not any native execution.
        self.assertTrue(all(item["machine_calls"] == 0 for item in GOLDEN_OBSERVATIONS))

    def test_05_wrong_shapes_and_profiles_preserve_entire_outputs(self):
        for entry in reference.EXPORTS:
            required = reference.OUTPUT_BYTES[entry]
            for length in (0, 1, 7, 8, 9, 15, 16, 17, 31, 64, 4096):
                if length == required:
                    continue
                for hz in (0, 12, 12287, MASK):
                    row = case_row(f"shape/{entry}/{length}/{hz}",
                                   entry, MASK, hz, length)
                    before = bytes(row["args"][2])
                    status, result = adapter.expected(row)
                    self.assertEqual(status, reference.INVALID)
                    self.assertEqual(bytes(result[2]), before)
                    self.assertEqual(bytes(row["args"][2]), before)
            for hz in (0, 1, 11, 12288, U32, 1 << 32, MASK):
                row = case_row(f"hz/{entry}/{hz}", entry, MASK, hz, required)
                status, result = adapter.expected(row)
                self.assertEqual(status, reference.INVALID)
                self.assertEqual(result[2], row["args"][2])

    def test_06_full_raw_values_hz_aliases_and_linux_operation_order(self):
        for entry in reference.EXPORTS:
            length = reference.OUTPUT_BYTES[entry]
            for hz in (12, 13, 20, 100, 125, 1000, 2000, 8192, 12287):
                for value in (0, 1, U32, 1 << 32, 1 << 63, MASK):
                    for high in (1 << 32, 1 << 63, U32 << 32):
                        row = case_row("profile-alias/" + entry,
                                       entry, value, high | hz, length)
                        before = (tuple(row["args"][:2]), bytes(row["args"][2]))
                        status, result = adapter.expected(row)
                        expected_status, output = reference.expected_bytes(
                            entry, value, hz, length)
                        self.assertEqual((status, bytes(result[2])),
                                         (expected_status, output))
                        self.assertEqual(result[:2], before[0])
                        self.assertEqual((tuple(row["args"][:2]), bytes(row["args"][2])),
                                         before)
        witnesses = (
            (reference.TIMESPEC, MASK, 20, (18446744073, 659551616)),
            (reference.TIMESPEC, MASK, 13, (18446744073, 632628539)),
            (reference.TIMESPEC, 1 << 32, 100, (42949672, 960000000)),
            (reference.TIMESPEC, 1 << 63, 20, (0, 0)),
            (reference.CLOCK, MASK, 100, (MASK,)),
            (reference.CLOCK, 1 << 32, 100, (4294967296,)),
            (reference.CLOCK, 1 << 63, 20, (9223372036854775808,)),
            (reference.CLOCK64, 1 << 63, 20, (0,)),
            (reference.CLOCK, MASK, 20, (18446744073709551611,)),
            (reference.CLOCK64, MASK, 20, (922337203685477575,)),
            (reference.REVERSE, 9223372036854775806, 200, (18446744073709551612,)),
            (reference.REVERSE, 9223372036854775807, 200, (MASK,)),
        )
        for entry, value, hz, words in witnesses:
            row = case_row("width-order-witness/" + entry, entry, value, hz,
                           reference.OUTPUT_BYTES[entry])
            before = bytes(row["args"][2])
            status, result = adapter.expected(row)
            self.assertEqual(status, 0)
            self.assertEqual(result[:2], (value, hz))
            self.assertEqual(bytes(result[2]),
                             b"".join(word.to_bytes(8, "little") for word in words))
            self.assertEqual(bytes(row["args"][2]), before)
        # Only HZ aliases low 32 bits. The value word is never narrowed.
        low = case_row("low-value", reference.CLOCK, 0, 100)
        high = case_row("high-value", reference.CLOCK, 1 << 32, 100)
        self.assertNotEqual(adapter.expected(low)[1][2], adapter.expected(high)[1][2])
        # A stored clock_t sign bit is data, while the separate status stays zero.
        status, args = adapter.expected(case_row("signed-clock", reference.CLOCK, MASK, 100))
        self.assertEqual((status, bytes(args[2])), (0, MASK.to_bytes(8, "little")))

    def test_07_clones_own_the_complete_output_and_keep_scalar_bits(self):
        for payload in (bytes(range(8)), bytearray(range(8)), memoryview(bytes(range(8))),
                        bytearray(range(16)), bytearray(), bytearray(range(64))):
            original = bytes(payload)
            copied = adapter.clone_args((MASK, 0xffffffff000003e8, payload))
            self.assertEqual(copied[:2], (MASK, 0xffffffff000003e8))
            self.assertIs(type(copied[2]), bytearray)
            self.assertEqual(bytes(copied[2]), original)
            if copied[2]:
                copied[2][-1] ^= 1
            self.assertEqual(bytes(payload), original)
            self.assertIsNot(copied[2], payload)
        fresh = adapter.selected_cases()
        self.assertEqual(fresh, self.rows)
        self.assertTrue(all(a["args"][2] is not b["args"][2]
                            for a, b in zip(fresh, self.rows)))

    def test_08_bad_python_carriers_and_mappings_are_refused(self):
        for arguments in (None, (), (0, 12), (0, 12, b"", 0),
                          (True, 12, b""), (0, False, b""), (-1, 12, b""),
                          (1 << 64, 12, b""), (0, -1, b""), (0, 1 << 64, b""),
                          (0, 12, "bytes"), (0, 12, [0] * 8),
                          (0, 12, memoryview(bytearray(16))[::2]),
                          (0, 12, memoryview(bytearray(16)).cast("Q"))):
            with self.assertRaises(ValueError):
                adapter.clone_args(arguments)
        good = case_row("valid", reference.CLOCK, 1, 1000)
        for field, value in (("entry", "unknown"), ("output_index", None),
                             ("output_index", True), ("output_index", 2.0),
                             ("output_index", 1), ("args", None)):
            changed = dict(good)
            changed[field] = value
            with self.assertRaises(ValueError):
                adapter.expected(changed)
        for changed in (None, [], {}):
            with self.assertRaises(ValueError):
                adapter.expected(changed)
        self.assertEqual(good, case_row("valid", reference.CLOCK, 1, 1000))

    def test_09_oracle_bridge_selects_export_and_rejects_incomplete_outputs(self):
        for entry in reference.EXPORTS:
            length = reference.OUTPUT_BYTES[entry]
            row = case_row("bridge/" + entry, entry, MASK, 0xffffffff00000064, length)
            before = bytes(row["args"][2])
            with mock.patch.object(adapter.source_reference, "expected_bytes",
                                   return_value=(0, b"\x71" * length)) as callback:
                status, result = adapter.expected(row)
                callback.assert_called_once_with(entry, MASK, 0xffffffff00000064, length)
                self.assertEqual((status, bytes(result[2])), (0, b"\x71" * length))
                self.assertEqual(result[:2], row["args"][:2])
            self.assertEqual(bytes(row["args"][2]), before)
            for replacement in (None, b"", b"short", b"x" * (length - 1),
                                b"x" * (length + 1), bytearray(length)):
                with mock.patch.object(adapter.source_reference, "expected_bytes",
                                       return_value=(0, replacement)):
                    with self.assertRaises(ValueError):
                        adapter.expected(row)
            with mock.patch.object(adapter.source_reference, "expected_bytes",
                                   return_value=(reference.INVALID, b"x" * length)):
                with self.assertRaises(ValueError):
                    adapter.expected(row)
            with mock.patch.object(adapter.source_reference, "expected_bytes",
                                   return_value=(reference.INVALID, None)):
                status, result = adapter.expected(row)
                self.assertEqual(status, reference.INVALID)
                self.assertEqual(bytes(result[2]), before)
                self.assertIsNot(result[2], row["args"][2])
            self.assertEqual(bytes(row["args"][2]), before)

    def test_10_thirty_four_pins_cover_twenty_nine_linux_and_complete_gnu_data(self):
        author_pins = json_assignment((ROOT / AUTHOR_REL).read_bytes(), "PINS")
        self.assertEqual(tuple(author_pins), adapter.AUTHOR_DATA_PINS)
        self.assertEqual(len(author_pins), 34)
        self.assertEqual(len({row["path"] for row in author_pins}), 34)
        paths = adapter.author_data_paths(ROOT, component=adapter.COMPONENT)
        self.assertEqual(paths, {ROOT / row["path"] for row in author_pins})
        lock = json.loads((ROOT / LOCK_REL).read_bytes())
        self.assertIs(type(lock["files"]), list)
        self.assertEqual(len(lock["files"]), 29)
        local_paths = {row["local_path"] for row in lock["files"]}
        self.assertEqual(len(local_paths), 29)
        by_path = {row["path"]: row for row in author_pins}
        self.assertLessEqual(local_paths, set(by_path))
        # Classify by the explicit lock, never an optional repository field.
        for row in lock["files"]:
            self.assertEqual(row["path"], row["local_path"])
            pin = by_path[row["local_path"]]
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(row[field], pin[field])
        non_linux = set(by_path) - local_paths
        self.assertEqual(non_linux, {
            "compatibility/hia-link-disjoint-toolchain-lock.json",
            "tests/compiler_reference/gcc_14_2_locked/gcc/doc/implement-c.texi",
            "tests/fixtures/linux_jiffies_clock_hz_v1/author_linux_units_to_jiffies_hz_v1.py.txt",
            "tests/fixtures/linux_jiffies_clock_hz_v1/linux_units_to_jiffies_hz_v1.hepta.txt",
            "tests/fixtures/linux_jiffies_clock_hz_v1/linux_units_to_jiffies_hz_v1_text.py.txt",
        })
        for pin in author_pins:
            raw = (ROOT / pin["path"]).read_bytes()
            self.assertEqual(len(raw), pin["bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), pin["sha256"])
            self.assertEqual(git_blob(raw), pin["git_blob"])
            self.assertEqual(stat.S_IMODE((ROOT / pin["path"]).stat().st_mode), pin["mode"])
        abi = json.loads((ROOT / ABI_REL).read_bytes())
        implementation = abi["implementation_reference"]
        gnu = by_path[implementation["local_path"]]
        self.assertEqual(implementation["repository"], "gcc-mirror/gcc")
        self.assertEqual(implementation["commit"],
                         "04696df09633baf97cdbbdd6e9929b9d472161d3")
        for field in ("bytes", "sha256", "git_blob", "mode"):
            self.assertEqual(implementation[field], gnu[field])

    def test_11_other_components_return_before_path_conversion_or_io(self):
        baseline = (ROOT / FIXTURE_REL / "linux_time64_native.shared20.py.txt").read_bytes()
        components = literal_assignment(baseline, "COMPONENTS")
        self.assertEqual(len(components), 20)
        self.assertNotIn(adapter.COMPONENT, components)
        class UnusableRoot:
            def __fspath__(self):
                raise AssertionError("wrong component must not convert the root")
        with mock.patch.object(adapter, "_checked_pin",
                               side_effect=AssertionError("unexpected file check")) as checked:
            for component in (*components, "unknown-component", "", None):
                self.assertEqual(adapter.author_data_paths(
                    UnusableRoot(), component=component), set())
            checked.assert_not_called()

    def test_12_changed_missing_and_wrong_mode_data_are_refused(self):
        with tempfile.TemporaryDirectory(prefix="jiffies-units-data-") as temporary:
            root = Path(temporary).resolve()
            path = root / "data.bin"
            raw = b"fixed whole source-data bytes\n"
            path.write_bytes(raw)
            path.chmod(0o644)
            pin = {"path": "data.bin", "bytes": len(raw), "mode": 0o644,
                   "sha256": hashlib.sha256(raw).hexdigest(), "git_blob": git_blob(raw)}
            self.assertEqual(adapter._checked_pin(root, pin), path)
            for field, value in (("bytes", len(raw) + 1), ("mode", 0o600),
                                 ("sha256", "0" * 64), ("git_blob", "0" * 40)):
                changed = dict(pin)
                changed[field] = value
                with self.assertRaises(AssertionError):
                    adapter._checked_pin(root, changed)
            path.write_bytes(raw[:-1] + b"!")
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, pin)
            path.write_bytes(raw)
            path.chmod(0o600)
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, pin)
            path.chmod(0o644)
            self.assertEqual(adapter._checked_pin(root, pin), path)
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                adapter._checked_pin(root, pin)

    def test_13_noncanonical_paths_and_symlink_data_are_refused(self):
        with tempfile.TemporaryDirectory(prefix="jiffies-units-path-") as temporary:
            root = Path(temporary).resolve()
            path = root / "data.bin"
            raw = b"source"
            path.write_bytes(raw)
            path.chmod(0o644)
            pin = {"path": "data.bin", "bytes": len(raw), "mode": 0o644,
                   "sha256": hashlib.sha256(raw).hexdigest(), "git_blob": git_blob(raw)}
            for name in ("../data.bin", str(path)):
                changed = dict(pin)
                changed["path"] = name
                with self.assertRaises(AssertionError):
                    adapter._checked_pin(root, changed)
            link = root / "link.bin"
            link.symlink_to(path)
            changed = dict(pin)
            changed["path"] = "link.bin"
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, changed)
            self.assertEqual(path.read_bytes(), raw)
            self.assertTrue(link.is_symlink())
        with self.assertRaises(AssertionError):
            adapter.author_data_paths(Path("."), component=adapter.COMPONENT)

    def test_14_actual_parent_runner_contract_and_no_execution_surface(self):
        baseline = (ROOT / FIXTURE_REL / "linux_time64_native.shared20.py.txt").read_bytes()
        self.assertEqual(git_blob(baseline), "c82c3ba15a0fe62bd56cff6acc44f408b4a77cbe")
        parent_tree = ast.parse(baseline)
        own_tree = ast.parse(Path(__file__).read_bytes())
        parent_guard = next(node for node in parent_tree.body
                            if isinstance(node, ast.FunctionDef) and node.name == "guard")
        own_guard = next(node for node in own_tree.body
                         if isinstance(node, ast.FunctionDef) and node.name == "guard")
        self.assertEqual(ast.dump(parent_guard, include_attributes=False),
                         ast.dump(own_guard, include_attributes=False))
        parent_functions = {node.name: ast.get_source_segment(baseline.decode("ascii"), node)
                            for node in parent_tree.body if isinstance(node, ast.FunctionDef)}
        self.assertIn('subject["cases"].expected(case)', parent_functions["validate_observation"])
        self.assertIn('function.restype = ctypes.c_uint64', parent_functions["loaded_exports"])
        self.assertIn('expected_indices = [index for index, value in enumerate(case["args"])',
                      parent_functions["validate_observation"])
        self.assertIn('roots[index] = root', parent_functions["run_host"])
        self.assertIn('arguments.extend((root.address, len(value)))', parent_functions["run_host"])
        self.assertIn('new_subject_calls', parent_functions["verify_host"])
        source = (ROOT / ADAPTER_REL).read_bytes()
        tree = ast.parse(source)
        allowed = {"__future__", "hashlib", "json", "pathlib", "stat",
                   "linux_jiffies_clock_hz_v1_cases",
                   "linux_jiffies_clock_hz_v1_reference"}
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(item.name for item in node.names)
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                imports.add(node.module)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, ("eval", "exec", "compile", "__import__"))
        self.assertLessEqual(imports, allowed)
        self.assertNotIn("ctypes", imports)
        self.assertNotIn("subprocess", imports)
        # This frozen parent does not register the new component. A later,
        # separate shared integration must add discovery/data/eight-offset branches.
        self.assertNotIn(adapter.COMPONENT, literal_assignment(baseline, "COMPONENTS"))

    def test_15_synthetic_record_mutations_fail_complete_root_checks(self):
        refused = 0
        for entry in reference.EXPORTS:
            length = reference.OUTPUT_BYTES[entry]
            hz = 13 if entry == reference.TIMESPEC else 100
            row = case_row("observer/" + entry, entry, MASK, hz, length)
            baseline = synthetic_observation(row, 7)
            self.check_synthetic(row, baseline, 7)
            mutations = []
            for label, index in (("prefix", 0), ("output-last", 39 + length - 1),
                                 ("suffix", -1)):
                changed = deepcopy(baseline)
                raw = bytearray.fromhex(changed["after"])
                raw[index] ^= 1
                changed["after"] = raw.hex()
                mutations.append((label, changed))
            for label, field, value in (
                    ("raw-return-high-bit", "result", 1 << 32),
                    ("bool-return", "result", False),
                    ("truncated-root", "after", baseline["after"][:-2]),
                    ("extended-root", "after", baseline["after"] + "00"),
                    ("view-position", "view_offset", 38),
                    ("wrong-offset", "offset", 0),
                    ("wrong-arguments", "arguments", (MASK - 1, hz)),
                    ("output-length", "output_length", length - 1),
                    ("machine-credit", "machine_calls", 1)):
                changed = deepcopy(baseline)
                changed[field] = value
                mutations.append((label, changed))
            self.assertEqual(len(mutations), 12)
            full = bytes.fromhex(baseline["after"])
            if entry == reference.TIMESPEC:
                changed = deepcopy(baseline)
                changed["after"] = (full[:39] + full[47:55] +
                                    full[39:47] + full[55:]).hex()
                mutations.append(("timespec-fields-swapped", changed))
                changed = deepcopy(baseline)
                changed["after"] = (full[:43] + b"\0" * 4 + full[47:]).hex()
                mutations.append(("timespec-seconds-narrowed-u32", changed))
            else:
                changed = deepcopy(baseline)
                changed["after"] = (full[:43] + b"\0" * 4 + full[47:]).hex()
                mutations.append(("clock-word-narrowed-u32", changed))
            for label, changed in mutations:
                with self.subTest(entry=entry, mutation=label):
                    self.assertNotEqual(
                        (changed, type(changed["result"])),
                        (baseline, type(baseline["result"])))
                    with self.assertRaises(AssertionError):
                        self.check_synthetic(row, changed, 7)
                    REFUSAL_OBSERVATIONS.append({
                        "kind": "synthetic-observation-refusal",
                        "id": entry + "/" + label,
                        "baseline": baseline, "changed": changed, "machine_calls": 0})
                    refused += 1
        self.assertEqual(refused, 53)

    def test_16_complete_adapter_inverse_and_unchanged_parent_helpers(self):
        original = (ROOT / FIXTURE_REL / "linux_units_to_jiffies_hz_native_cases.py.txt").read_text("ascii")
        current = (ROOT / ADAPTER_REL).read_text("ascii")
        proof = json.loads((ROOT / FIXTURE_REL / "adapter-whole-inverse.json").read_bytes())
        self.assertEqual(proof["parent_git"], "646ac97304a1ff80a143f6fb3079859856252310")
        self.assertEqual(git_blob(original.encode("ascii")), proof["parent_git"])
        self.assertEqual((len(original), len(current)), (12105, 13872))
        self.assertEqual(len(proof["edits"]), 11)
        forward = original
        for edit in proof["edits"]:
            self.assertEqual(forward.count(edit["old"]), edit["count"])
            self.assertEqual(forward.index(edit["old"]), edit["position"])
            forward = forward.replace(edit["old"], edit["new"], edit["count"])
        self.assertEqual(forward, current)
        restored = current
        for edit in reversed(proof["edits"]):
            self.assertEqual(restored.count(edit["new"]), edit["count"])
            restored = restored.replace(edit["new"], edit["old"], edit["count"])
        self.assertEqual(restored, original)
        def functions(text):
            tree = ast.parse(text)
            return {node.name: ast.get_source_segment(text, node)
                    for node in tree.body if isinstance(node, ast.FunctionDef)}
        before, after = functions(original), functions(current)
        self.assertEqual(set(before), set(after))
        for name in ("clone_args", "expected", "_checked_pin"):
            self.assertEqual(before[name], after[name])
        parent_controls = (ROOT / FIXTURE_REL /
                           "test_linux_units_to_jiffies_hz_native_cases.py.txt").read_text("ascii")
        self.assertEqual(git_blob(parent_controls.encode("ascii")),
                         "ec2d473fbd8a655fccc18dc10a88550e31e0d9bd")
        old_helpers, new_helpers = functions(parent_controls), functions(Path(__file__).read_text("ascii"))
        self.assertEqual(set(old_helpers), set(new_helpers))
        self.assertEqual(set(old_helpers), {
            "git_blob", "read_frozen", "json_assignment", "literal_assignment",
            "literal_goldens", "case_row", "guard", "synthetic_observation",
        })
        for name in old_helpers:
            self.assertEqual(old_helpers[name], new_helpers[name])


if __name__ == "__main__":
    unittest.main()
