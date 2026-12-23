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

import linux_jiffies_to_units_hz_native_cases as adapter
import linux_jiffies_to_units_hz_v1_cases as source_cases
import linux_jiffies_to_units_hz_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
ABI_REL = "compatibility/native-linux-jiffies-to-units-hz-v1-abi.json"
LOCK_REL = "compatibility/native-linux-jiffies-to-units-hz-v1-linux-source-lock.json"
AUTHOR_REL = "tools/author_linux_jiffies_to_units_hz_v1.py"
SOURCE_REL = "src/linux_jiffies_to_units_hz_v1.hepta"
ADAPTER_REL = "tests/linux_jiffies_to_units_hz_native_cases.py"
FIXTURE_REL = "tests/fixtures/linux_jiffies_to_units_hz_native_adapter"
GOLDEN_REL = "tests/fixtures/linux_jiffies_to_units_hz_v1/literal_goldens.py.txt"
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
FROZEN_INPUTS = tuple(json.loads("[{\"path\":\"src/linux_jiffies_to_units_hz_v1.hepta\",\"bytes\":10396,\"git_blob\":\"66c33fef78d1fc1949d931f386ec3ebab6e45eb2\",\"mode\":420},{\"path\":\"tools/author_linux_jiffies_to_units_hz_v1.py\",\"bytes\":48059,\"git_blob\":\"16f8f4081c922cb89eeef0cef589d1c2e28c4298\",\"mode\":420},{\"path\":\"compatibility/native-linux-jiffies-to-units-hz-v1-abi.json\",\"bytes\":5255,\"git_blob\":\"388d3fe173003377834d53c128dc4e29111c21ee\",\"mode\":420},{\"path\":\"compatibility/native-linux-jiffies-to-units-hz-v1-linux-source-lock.json\",\"bytes\":13473,\"git_blob\":\"3ad41174c72dbb93807916e1090c07c7c69b0146\",\"mode\":420},{\"path\":\"tests/linux_jiffies_to_units_hz_v1_text.py\",\"bytes\":19284,\"git_blob\":\"e7c0030b1d7ea41e99f450ff192151956df927ff\",\"mode\":420},{\"path\":\"tests/linux_jiffies_to_units_hz_v1_reference.py\",\"bytes\":1982,\"git_blob\":\"d16e8cea9355136aabf33a099fc04dab24478830\",\"mode\":420},{\"path\":\"tests/linux_jiffies_to_units_hz_v1_cases.py\",\"bytes\":3372,\"git_blob\":\"86a08d63960f688c515b624fe2e3882989ebf7e5\",\"mode\":420},{\"path\":\"tests/test_linux_jiffies_to_units_hz_v1.py\",\"bytes\":66117,\"git_blob\":\"661b987eb18e0cbe6d0e0bdc5d553ae0f816997d\",\"mode\":420},{\"path\":\"tests/fixtures/linux_jiffies_to_units_hz_v1/literal_goldens.py.txt\",\"bytes\":5646,\"git_blob\":\"45d70d1ad4fdbe4d3c904d6ce62af2a6a2aceb47\",\"mode\":420},{\"path\":\"tests/fixtures/linux_jiffies_to_units_hz_native_adapter/linux_jiffies64_to_units_hz_native_cases.py.txt\",\"bytes\":9671,\"git_blob\":\"75763598e0eb92ed1a69fed19ef0d7e222d4fbc8\",\"mode\":420},{\"path\":\"tests/fixtures/linux_jiffies_to_units_hz_native_adapter/linux_time64_native.0b8c.py.txt\",\"bytes\":52435,\"git_blob\":\"37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9\",\"mode\":420},{\"path\":\"tests/fixtures/linux_jiffies_to_units_hz_native_adapter/adapter-whole-inverse.json\",\"bytes\":15788,\"git_blob\":\"6d2d78b11a07fdcfb6259dc823405e491fc66397\",\"mode\":420}]"))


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


class JiffiesToUnitsNativeCasesControls(unittest.TestCase):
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
        self.assertEqual(abi["source_counts"], {"functions": 6, "blocks": 26, "instructions": 149})
        self.assertEqual((abi["export_count"], abi["import_count"]), (3, 0))
        self.assertEqual(abi["imports"], [])
        self.assertEqual(tuple(record["name"] for record in abi["exports"]), adapter.EXPORTS)
        self.assertEqual(adapter.EXPORTS, reference.EXPORTS)
        for record in abi["exports"]:
            self.assertEqual(record["parameter_codes"], [1, 1, 7])
            self.assertEqual(record["scalar_register_words"], 4)
            self.assertEqual((record["result"], record["result_code"]), ("u64", 1))
            self.assertEqual((record["effect_mask"], record["metadata_contract"]), (12, 1))
        self.assertEqual(abi["expected_object"]["metadata_bytes"], 32 + 320 * 3)
        self.assertEqual(abi["expected_object"]["metadata_bytes"], 992)
        self.assertEqual(abi["output_bytes"], 8)
        self.assertEqual(abi["linux_reference"],
                         {"commit": locked["commit"], "lock": LOCK_REL})
        self.assertEqual(locked["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(abi["linux_source_lock"], LOCK_REL)
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertFalse(abi["default_runtime_integrated"])

    def test_02_all_original_case_fields_order_and_words_are_retained(self):
        self.assertEqual(len(self.originals), 41121)
        self.assertEqual(len(self.rows), len(self.originals))
        self.assertEqual(len({row["id"] for row in self.rows}), len(self.rows))
        self.assertEqual(len({id(row["args"][2]) for row in self.rows}), len(self.rows))
        original_fields = {"name", "function", "raw_ticks", "raw_hz", "output_length"}
        for index, (original, row) in enumerate(zip(self.originals, self.rows)):
            self.assertEqual({key: row[key] for key in original_fields}, vars(original))
            self.assertEqual(row["id"], original.name)
            self.assertEqual(row["entry"], original.function)
            self.assertEqual(row["output_index"], 2)
            self.assertEqual(row["origin"], "original-jiffies-lp64-to-units-source-corpus")
            self.assertIs(type(row["args"]), tuple)
            self.assertEqual(row["args"][:2], (original.raw_ticks, original.raw_hz))
            self.assertIs(type(row["args"][2]), bytearray)
            self.assertEqual(row["args"][2], bytearray(
                (53 + 17 * index + 43 * offset) & 255
                for offset in range(original.output_length)))
        self.assertEqual(Counter(row["entry"] for row in self.rows),
                         {reference.MSECS: 13699, reference.USECS: 13711,
                          reference.NSECS: 13711})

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
                if row["entry"] in (reference.MSECS, reference.USECS):
                    self.assertLessEqual(value, U32)
                    self.assertEqual(final_args[2][4:], b"\0" * 4)
                else:
                    self.assertLessEqual(value, U32 * 1000)
                    self.assertEqual(value % 1000, 0)
            item = synthetic_observation(row, index % 8)
            self.check_synthetic(row, item, index % 8)
            OBSERVATIONS.append(item)
            statuses[result] += 1
        self.assertEqual(statuses, {0: 41004, reference.INVALID: 117})

    def test_04_all_literal_goldens_at_eight_planned_offsets(self):
        goldens = literal_goldens()
        self.assertEqual(len(goldens), 72)
        self.assertEqual(len({row[0] for row in goldens}), 72)
        for name, kind, ticks, hz, length, status, value in goldens:
            functions = {"msecs": reference.MSECS, "usecs": reference.USECS,
                         "nsecs": reference.NSECS}
            self.assertIn(kind, functions)
            entry = functions[kind]
            row = case_row("literal/" + name, entry, ticks, hz, length)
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
        self.assertEqual(len(self.rows) * len(adapter.PLANNED_ALIGNMENTS), 328968)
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

    def test_06_full_raw_words_low32_aliases_and_lp64_width_witnesses(self):
        for entry in reference.EXPORTS:
            for hz in (12, 13, 125, 1000, 2000, 12287):
                for high in (1, 0x80000000, U32):
                    raw_hz = (high << 32) | hz
                    original = case_row(f"raw/{entry}/{hz}/{high}", entry, MASK, raw_hz)
                    before = tuple(original["args"][:2])
                    status, result = adapter.expected(original)
                    self.assertEqual(result[:2], before)
                    self.assertEqual(tuple(original["args"][:2]), before)
                    expected_status, expected_bytes = reference.expected_bytes(entry, MASK, hz)
                    self.assertEqual((status, bytes(result[2])), (expected_status, expected_bytes))
        witnesses = (
            (reference.MSECS, MASK, 1000, 4294967295),
            (reference.MSECS, MASK, 2000, 0),
            (reference.MSECS, MASK - 1, 2000, 4294967295),
            (reference.MSECS, 1 << 32, 1000, 0),
            (reference.MSECS, 1, 13, 77),
            (reference.USECS, MASK, 2000, 4294966796),
            (reference.USECS, 1, 13, 76923),
            (reference.NSECS, MASK, 2000, 4294966796000),
            (reference.NSECS, 1, 13, 76923000),
        )
        for entry, ticks, hz, value in witnesses:
            row = case_row("width-witness/" + entry, entry, ticks, hz)
            before = bytes(row["args"][2])
            status, result = adapter.expected(row)
            self.assertEqual(status, 0)
            self.assertEqual(result[:2], (ticks, hz))
            self.assertEqual(bytes(result[2]), value.to_bytes(8, "little"))
            self.assertEqual(bytes(row["args"][2]), before)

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

    def test_10_twenty_three_pins_cover_full_author_and_twenty_linux_inputs(self):
        author_pins = json_assignment((ROOT / AUTHOR_REL).read_bytes(), "PINS")
        self.assertEqual(tuple(author_pins), adapter.AUTHOR_DATA_PINS)
        self.assertEqual(len(author_pins), 23)
        paths = adapter.author_data_paths(ROOT, component=adapter.COMPONENT)
        self.assertEqual(paths, {ROOT / row["path"] for row in author_pins})
        lock = json.loads((ROOT / LOCK_REL).read_bytes())
        self.assertEqual(len(lock["files"]), 20)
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
            "tests/fixtures/linux_jiffies_to_units_hz_v1/linux_jiffies64_to_units_hz_v1.hepta.txt",
            "tests/fixtures/linux_jiffies_to_units_hz_v1/linux_jiffies64_to_units_hz_v1_text.py.txt",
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
        baseline = (ROOT / FIXTURE_REL / "linux_time64_native.0b8c.py.txt").read_bytes()
        components = literal_assignment(baseline, "COMPONENTS")
        self.assertEqual(len(components), 18)
        self.assertNotIn(adapter.COMPONENT, components)
        class UnusableRoot:
            def __fspath__(self):
                raise AssertionError("wrong component must not convert the root")
        with mock.patch.object(adapter, "_checked_pin",
                               side_effect=AssertionError("unexpected file check")) as checked:
            for component in (*components, "jiffies64_to_units_hz", "", None):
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
        baseline = (ROOT / FIXTURE_REL / "linux_time64_native.0b8c.py.txt").read_bytes()
        self.assertEqual(git_blob(baseline), "37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9")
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
                   "linux_jiffies_to_units_hz_v1_cases",
                   "linux_jiffies_to_units_hz_v1_reference"}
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
        original = (ROOT / FIXTURE_REL / "linux_jiffies64_to_units_hz_native_cases.py.txt").read_text("ascii")
        current = (ROOT / ADAPTER_REL).read_text("ascii")
        proof = json.loads((ROOT / FIXTURE_REL / "adapter-whole-inverse.json").read_bytes())
        self.assertEqual(proof["parent_git"], "75763598e0eb92ed1a69fed19ef0d7e222d4fbc8")
        self.assertEqual(git_blob(original.encode("ascii")), proof["parent_git"])
        self.assertEqual((len(original), len(current)), (9671, 10761))
        self.assertEqual(len(proof["edits"]), 9)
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
