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

import linux_units_to_jiffies_hz_native_cases as adapter
import linux_units_to_jiffies_hz_v1_cases as source_cases
import linux_units_to_jiffies_hz_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
ABI_REL = "compatibility/native-linux-units-to-jiffies-hz-v1-abi.json"
LOCK_REL = "compatibility/native-linux-units-to-jiffies-hz-v1-linux-source-lock.json"
AUTHOR_REL = "tools/author_linux_units_to_jiffies_hz_v1.py"
SOURCE_REL = "src/linux_units_to_jiffies_hz_v1.hepta"
ADAPTER_REL = "tests/linux_units_to_jiffies_hz_native_cases.py"
FIXTURE_REL = "tests/fixtures/linux_units_to_jiffies_hz_native_adapter"
GOLDEN_REL = "tests/fixtures/linux_units_to_jiffies_hz_v1/literal_goldens.py.txt"
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
FROZEN_INPUTS = tuple(json.loads("[{\"path\":\"src/linux_units_to_jiffies_hz_v1.hepta\",\"bytes\":16218,\"git_blob\":\"ed65cf7942ee945ac3c5e43ce2b0372134ee0bca\",\"mode\":420,\"sha256\":\"8cba9ca9b3d07e354fa00a9ec0ba3c408236fbeb0677654d33ca56fe1bf22064\"},{\"path\":\"tools/author_linux_units_to_jiffies_hz_v1.py\",\"bytes\":71655,\"git_blob\":\"9efd8f0b5c9b5d5f818cac32d9f5484368b5ac8e\",\"mode\":420,\"sha256\":\"cba7767fde742cf8736a8d5b13f7eabc3398f25c32316e9cf2c9c22e8b78d796\"},{\"path\":\"compatibility/native-linux-units-to-jiffies-hz-v1-abi.json\",\"bytes\":9524,\"git_blob\":\"c4458b6fb96da71c9582e5a1b307caf6e741ba89\",\"mode\":420,\"sha256\":\"a0901ebe922ffb1a17eb3a36599ffbf2891211a7baba9add91ca669f67e8d747\"},{\"path\":\"compatibility/native-linux-units-to-jiffies-hz-v1-linux-source-lock.json\",\"bytes\":17451,\"git_blob\":\"578dd182bf27d74fd5dec8f8ce13d228d7229f7a\",\"mode\":420,\"sha256\":\"6294ad14e09cf57f26c4ebaa042140681949b551d7c884fead90e9055facc339\"},{\"path\":\"tests/linux_units_to_jiffies_hz_v1_text.py\",\"bytes\":19930,\"git_blob\":\"cd1a11680249b0469e706fd7640e12716939ff6b\",\"mode\":420,\"sha256\":\"04bbfa3d498138931ffbfec42f17b52c42dc58ff0bac8d59e44dd16c538541bd\"},{\"path\":\"tests/linux_units_to_jiffies_hz_v1_reference.py\",\"bytes\":4662,\"git_blob\":\"3e42e5a89bcfa891adb67fc2b07c82fd996b6768\",\"mode\":420,\"sha256\":\"81169fc88206627f9f13093cb8e1aa9077e2b53213db4cea5221632b9a6c18ac\"},{\"path\":\"tests/linux_units_to_jiffies_hz_v1_cases.py\",\"bytes\":4563,\"git_blob\":\"4bacb25e2ed0675195137f0993cd4fbf5f634845\",\"mode\":420,\"sha256\":\"95fa70ad2f4b57418d5850b57973b4ece8bcb37b12740eaed7eba734a2a59a72\"},{\"path\":\"tests/test_linux_units_to_jiffies_hz_v1.py\",\"bytes\":72789,\"git_blob\":\"fdacc9d744db3ef745b52f00d9fc59f5c9d9b127\",\"mode\":420,\"sha256\":\"aaafc1a2622a952bda66539bafc8b85adc6685862084e6dacb96aabbca00c0b9\"},{\"path\":\"tests/fixtures/linux_units_to_jiffies_hz_v1/literal_goldens.py.txt\",\"bytes\":8895,\"git_blob\":\"3b92734ed4098a1e9d91960f0a159d8fc0e33dbe\",\"mode\":420,\"sha256\":\"1e484b93dc05264cb5b67ee8d30df21475a3228a5cf1dd8a629000e92598da34\"},{\"path\":\"tests/fixtures/linux_units_to_jiffies_hz_v1/fixed_point_constants.py.txt\",\"bytes\":1571,\"git_blob\":\"cee3a29508699feb93bbd73a5bb4e051a5597977\",\"mode\":420,\"sha256\":\"225b3ceea2f810e343c0212792cc44aca53d2892aa2e0696448c6b569f513ad1\"},{\"path\":\"tests/fixtures/linux_units_to_jiffies_hz_native_adapter/linux_jiffies_to_units_hz_native_cases.py.txt\",\"bytes\":10761,\"git_blob\":\"f2c058ca952e7f82886becda02cc97291b64935b\",\"mode\":420,\"sha256\":\"873fbad4c2cbf2a83ae2f8b6f708ef1545ea75a9ba885b032ad13635d3508905\"},{\"path\":\"tests/fixtures/linux_units_to_jiffies_hz_native_adapter/linux_time64_native.shared20.py.txt\",\"bytes\":53257,\"git_blob\":\"c82c3ba15a0fe62bd56cff6acc44f408b4a77cbe\",\"mode\":420,\"sha256\":\"806510aef04ce0c3ee8dbf9a5e512082469cf4b7e7a62eba5e51ceaaa1ec7039\"},{\"path\":\"tests/fixtures/linux_units_to_jiffies_hz_native_adapter/adapter-whole-inverse.json\",\"bytes\":18315,\"sha256\":\"cebe93505afffd20697849fe142d715276e1d0e3855edd7e95b81ba66bae571f\",\"git_blob\":\"6f3ac2f5d3be237a82743a25c38442c053f5f4e6\",\"mode\":420}]"))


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


class UnitsToJiffiesNativeCasesControls(unittest.TestCase):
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
        for pin in FROZEN_INPUTS:
            with self.subTest(path=pin["path"]):
                read_frozen(pin)
        abi = json.loads((ROOT / ABI_REL).read_bytes())
        locked = json.loads((ROOT / LOCK_REL).read_bytes())
        raw = (ROOT / SOURCE_REL).read_bytes()
        self.assertEqual(git_blob(raw), abi["source_identity"]["git_blob"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), abi["source_identity"]["sha256"])
        self.assertEqual(abi["source_counts"], {"functions": 5, "blocks": 38, "instructions": 196})
        self.assertEqual((abi["export_count"], abi["import_count"]), (2, 0))
        self.assertEqual(abi["imports"], [])
        self.assertEqual(tuple(record["name"] for record in abi["exports"]), adapter.EXPORTS)
        self.assertEqual(adapter.EXPORTS, reference.EXPORTS)
        for record in abi["exports"]:
            self.assertEqual(record["parameter_codes"], [1, 1, 7])
            self.assertEqual(record["scalar_register_words"], 4)
            self.assertEqual((record["result"], record["result_code"]), ("u64", 1))
            self.assertEqual((record["effect_mask"], record["metadata_contract"]), (12, 1))
        self.assertEqual(abi["expected_object"]["metadata_bytes"], 32 + 320 * 2)
        self.assertEqual(abi["expected_object"]["metadata_bytes"], 672)
        self.assertEqual(abi["output_bytes"], 8)
        self.assertEqual(abi["linux_reference"],
                         {"commit": locked["commit"], "lock": LOCK_REL})
        self.assertEqual(locked["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(abi["linux_source_lock"], LOCK_REL)
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertFalse(abi["default_runtime_integrated"])

    def test_02_all_original_case_fields_order_and_words_are_retained(self):
        self.assertEqual(len(self.originals), 52473)
        self.assertEqual(len(self.rows), len(self.originals))
        self.assertEqual(len({row["id"] for row in self.rows}), len(self.rows))
        self.assertEqual(len({id(row["args"][2]) for row in self.rows}), len(self.rows))
        original_fields = {"name", "function", "raw_units", "raw_hz", "output_length"}
        for index, (original, row) in enumerate(zip(self.originals, self.rows)):
            self.assertEqual({key: row[key] for key in original_fields}, vars(original))
            self.assertEqual(row["id"], original.name)
            self.assertEqual(row["entry"], original.function)
            self.assertEqual(row["output_index"], 2)
            self.assertEqual(row["origin"], "original-units-to-jiffies-lp64-source-corpus")
            self.assertIs(type(row["args"]), tuple)
            self.assertEqual(row["args"][:2], (original.raw_units, original.raw_hz))
            self.assertIs(type(row["args"][2]), bytearray)
            self.assertEqual(row["args"][2], bytearray(
                (53 + 17 * index + 43 * offset) & 255
                for offset in range(original.output_length)))
        self.assertEqual(Counter(row["entry"] for row in self.rows),
                         {reference.MSECS: 26225, reference.USECS: 26248})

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
                value = int.from_bytes(final_args[2], "little")
                self.assertLessEqual(value, reference.MAX_JIFFY_OFFSET)
                self.assertEqual(bytes(final_args[2]), value.to_bytes(8, "little"))
            item = synthetic_observation(row, index % 8)
            self.check_synthetic(row, item, index % 8)
            OBSERVATIONS.append(item)
            statuses[result] += 1
        self.assertEqual(statuses, {0: 52395, reference.INVALID: 78})

    def test_04_all_literal_goldens_at_eight_planned_offsets(self):
        goldens = literal_goldens()
        self.assertEqual(len(goldens), 116)
        self.assertEqual(len({row[0] for row in goldens}), 116)
        for name, kind, units, hz, length, status, value in goldens:
            functions = {"msecs": reference.MSECS, "usecs": reference.USECS}
            self.assertIn(kind, functions)
            entry = functions[kind]
            row = case_row("literal/" + name, entry, units, hz, length)
            actual, args = adapter.expected(row)
            self.assertEqual(actual, status)
            if status == 0:
                self.assertEqual(int.from_bytes(args[2], "little"), value)
            else:
                self.assertEqual(args[2], row["args"][2])
            for offset in adapter.PLANNED_ALIGNMENTS:
                item = synthetic_observation(row, offset)
                self.check_synthetic(row, item, offset)
                GOLDEN_OBSERVATIONS.append(item)
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        self.assertEqual(len(self.rows) * len(adapter.PLANNED_ALIGNMENTS), 419784)
        # This is an explicit future campaign plan, never a machine-call result.
        self.assertTrue(all(item["machine_calls"] == 0 for item in GOLDEN_OBSERVATIONS))

    def test_05_wrong_shapes_and_profiles_preserve_entire_outputs(self):
        for entry in reference.EXPORTS:
            for length in (0, 1, 7, 9, 16, 31, 64):
                for hz in (0, 12, 12287, MASK):
                    row = case_row(f"shape/{entry}/{length}/{hz}",
                                   entry, MASK, hz, length)
                    before = bytes(row["args"][2])
                    status, result = adapter.expected(row)
                    self.assertEqual(status, reference.INVALID)
                    self.assertEqual(bytes(result[2]), before)
                    self.assertEqual(bytes(row["args"][2]), before)
            for hz in (0, 1, 11, 12288, U32, 1 << 32, MASK):
                row = case_row(f"hz/{entry}/{hz}", entry, MASK, hz)
                status, result = adapter.expected(row)
                self.assertEqual(status, reference.INVALID)
                self.assertEqual(result[2], row["args"][2])

    def test_06_full_raw_words_aliases_sentinels_and_fixed_point_witnesses(self):
        for entry in reference.EXPORTS:
            for hz in (12, 13, 125, 1000, 2000, 8192, 12287):
                for units in (0, 1, (1 << 31) - 1, 1 << 31, U32):
                    for high in (1 << 32, 1 << 63, U32 << 32):
                        for raw_units, raw_hz in ((high | units, hz),
                                                  (units, high | hz),
                                                  (high | units, high | hz)):
                            row = case_row("raw-alias/" + entry, entry, raw_units, raw_hz)
                            original = (tuple(row["args"][:2]), bytes(row["args"][2]))
                            status, result = adapter.expected(row)
                            expected_status, output = reference.expected_bytes(entry, units, hz)
                            self.assertEqual((status, bytes(result[2])),
                                             (expected_status, output))
                            self.assertEqual(result[:2], original[0])
                            self.assertEqual((tuple(row["args"][:2]), bytes(row["args"][2])),
                                             original)
        witnesses = (
            (reference.MSECS, 2147483647, 1000, 2147483647),
            (reference.MSECS, 2147483648, 1000, 4611686018427387902),
            (reference.MSECS, U32, 1000, 4611686018427387902),
            (reference.MSECS, (1 << 32) | 1, 1000, 1),
            (reference.MSECS, (1 << 63) | 1, 13, 1),
            (reference.MSECS, 0, 8192, 0),
            (reference.MSECS, 1, 8192, 4611686018427387902),
            (reference.MSECS, 1431655765, 3000, 4294967295),
            (reference.MSECS, 1431655766, 3000, 4611686018427387902),
            (reference.MSECS, 2147483647, 5000, 10737418235),
            (reference.MSECS, 613566757, 7000, 4294967299),
            (reference.MSECS, 1717986919, 10000, 17179869190),
            (reference.MSECS, 2147483647, 17, 36507223),
            (reference.USECS, 2147483648, 1000, 2147484),
            (reference.USECS, 4294965296, 1000, 4294966),
            (reference.USECS, 4294965297, 1000, 4611686018427387902),
            (reference.USECS, 3369016280, 2027, 6828997),
            (reference.USECS, 3369016281, 2027, 4611686018427387902),
        )
        for entry, units, hz, value in witnesses:
            row = case_row("width-witness/" + entry, entry, units, hz)
            before = bytes(row["args"][2])
            status, result = adapter.expected(row)
            self.assertEqual(status, 0)
            self.assertEqual(result[:2], (units, hz))
            self.assertEqual(bytes(result[2]), value.to_bytes(8, "little"))
            self.assertEqual(bytes(row["args"][2]), before)
        self.assertEqual(reference.MAX_JIFFY_OFFSET, 4611686018427387902)
        for entry, units, hz, unit, exact in (
                (reference.MSECS, 2147483647, 17, 1000, 36507223),
                (reference.USECS, 3369016280, 2027, 1000000, 6828997)):
            row = case_row("fixed-point-not-ideal/" + entry, entry, units, hz)
            status, result = adapter.expected(row)
            self.assertEqual((status, int.from_bytes(result[2], "little")), (0, exact))
            self.assertNotEqual(exact, (units * hz + unit - 1) // unit)

    def test_07_clones_own_the_complete_output_and_keep_scalar_bits(self):
        for payload in (bytes(range(8)), bytearray(range(8)), memoryview(bytes(range(8))),
                        bytearray(), bytearray(range(64))):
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
        good = case_row("valid", reference.MSECS, 1, 1000)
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
        self.assertEqual(good, case_row("valid", reference.MSECS, 1, 1000))

    def test_09_oracle_bridge_selects_export_and_rejects_incomplete_outputs(self):
        for entry in reference.EXPORTS:
            row = case_row("forward/" + entry, entry, MASK, 0xffffffff000003e8)
            before = bytes(row["args"][2])
            with mock.patch.object(adapter.source_reference, "expected_bytes",
                                   return_value=(0, b"\x71" * 8)) as callback:
                status, result = adapter.expected(row)
                callback.assert_called_once_with(entry, MASK, 0xffffffff000003e8, 8)
                self.assertEqual((status, bytes(result[2])), (0, b"\x71" * 8))
                self.assertEqual(result[:2], row["args"][:2])
            self.assertEqual(bytes(row["args"][2]), before)
            for replacement in (None, b"", b"short", b"x" * 9, bytearray(8)):
                with mock.patch.object(adapter.source_reference, "expected_bytes",
                                       return_value=(0, replacement)):
                    with self.assertRaises(ValueError):
                        adapter.expected(row)
            with mock.patch.object(adapter.source_reference, "expected_bytes",
                                   return_value=(reference.INVALID, b"x" * 8)):
                with self.assertRaises(ValueError):
                    adapter.expected(row)
            with mock.patch.object(adapter.source_reference, "expected_bytes",
                                   return_value=(reference.INVALID, None)):
                status, result = adapter.expected(row)
                self.assertEqual(status, reference.INVALID)
                self.assertEqual(bytes(result[2]), before)
                self.assertIsNot(result[2], row["args"][2])
            self.assertEqual(bytes(row["args"][2]), before)

    def test_10_twenty_eight_pins_cover_full_author_and_twenty_four_linux_inputs(self):
        author_pins = json_assignment((ROOT / AUTHOR_REL).read_bytes(), "PINS")
        self.assertEqual(tuple(author_pins), adapter.AUTHOR_DATA_PINS)
        self.assertEqual(len(author_pins), 28)
        paths = adapter.author_data_paths(ROOT, component=adapter.COMPONENT)
        self.assertEqual(paths, {ROOT / row["path"] for row in author_pins})
        lock = json.loads((ROOT / LOCK_REL).read_bytes())
        self.assertEqual(len(lock["files"]), 24)
        linux = {row["path"]: row for row in author_pins
                 if row["path"].startswith("tests/linux_reference/")}
        self.assertEqual(set(linux), {row["local_path"] for row in lock["files"]})
        for row in lock["files"]:
            self.assertEqual(row["path"], row["local_path"])
            pin = linux[row["local_path"]]
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(row[field], pin[field])
        non_linux = {row["path"] for row in author_pins} - set(linux)
        self.assertEqual(non_linux, {
            "compatibility/hia-link-disjoint-toolchain-lock.json",
            "tests/fixtures/linux_units_to_jiffies_hz_v1/author_linux_jiffies_to_units_hz_v1.py.txt",
            "tests/fixtures/linux_units_to_jiffies_hz_v1/linux_jiffies_to_units_hz_v1.hepta.txt",
            "tests/fixtures/linux_units_to_jiffies_hz_v1/linux_jiffies_to_units_hz_v1_text.py.txt",
        })
        for pin in author_pins:
            raw = (ROOT / pin["path"]).read_bytes()
            self.assertEqual(len(raw), pin["bytes"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), pin["sha256"])
            self.assertEqual(git_blob(raw), pin["git_blob"])
            self.assertEqual(stat.S_IMODE((ROOT / pin["path"]).stat().st_mode), pin["mode"])
        generated = ROOT / "tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc"
        self.assertEqual(len(generated.read_bytes()), 3093)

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
                   "linux_units_to_jiffies_hz_v1_cases",
                   "linux_units_to_jiffies_hz_v1_reference"}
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
        row = case_row("observer", reference.MSECS, MASK, 1000)
        baseline = synthetic_observation(row, 7)
        self.check_synthetic(row, baseline, 7)
        mutations = []
        for label, index in (("prefix", 0), ("output", 39 + 7), ("suffix", -1)):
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
                ("wrong-arguments", "arguments", (MASK - 1, 1000)),
                ("output-length", "output_length", 7),
                ("machine-credit", "machine_calls", 1)):
            changed = deepcopy(baseline)
            changed[field] = value
            mutations.append((label, changed))
        self.assertEqual(len(mutations), 12)
        for label, changed in mutations:
            with self.subTest(mutation=label):
                with self.assertRaises(AssertionError):
                    self.check_synthetic(row, changed, 7)
                REFUSAL_OBSERVATIONS.append({
                    "kind": "synthetic-observation-refusal", "id": label,
                    "baseline": baseline, "changed": changed, "machine_calls": 0})

    def test_16_complete_adapter_inverse_and_unchanged_read_helpers(self):
        original = (ROOT / FIXTURE_REL / "linux_jiffies_to_units_hz_native_cases.py.txt").read_text("ascii")
        current = (ROOT / ADAPTER_REL).read_text("ascii")
        proof = json.loads((ROOT / FIXTURE_REL / "adapter-whole-inverse.json").read_bytes())
        self.assertEqual(proof["parent_git"], "f2c058ca952e7f82886becda02cc97291b64935b")
        self.assertEqual(git_blob(original.encode("ascii")), proof["parent_git"])
        self.assertEqual((len(original), len(current)), (10761, 12105))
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


if __name__ == "__main__":
    unittest.main()
