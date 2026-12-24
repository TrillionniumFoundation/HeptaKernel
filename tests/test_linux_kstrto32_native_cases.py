#!/usr/bin/env python3
"""Pure data/ABI controls for the bounded two-entry kstrto32 ordinary adapter.

No HIA interpreter, author, generic native runner, ctypes or process is imported.
Synthetic observations contain complete bytes and relative offsets, not addresses.
The frozen SOURCE22 corpus and controls are read as data; SOURCE22 is not rerun.
Unsigned16 and signed19 data parents are explicit immutable ancestors; their
private runner proposals do not confer machine qualification on this candidate.
"""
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
import linux_kstrto32_native_cases as adapter
import linux_kstrto32_v1_cases as source_cases
import linux_kstrto32_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_kstrto32_native_adapter/"
MASK = (1 << 64) - 1
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
DOMAIN_OBSERVATIONS = []
FROZEN_INPUTS = tuple(json.loads(r'''[
  {
    "bytes": 27284,
    "git_blob": "5db1ee6459db9410976cb4618c34b3b6708d240f",
    "mode": 420,
    "path": "src/linux_kstrto32_v1.hepta",
    "sha256": "7e05b6c07a0316929cd1c532125765bf76bf07378bc7c237001899567db3ea0e"
  },
  {
    "bytes": 56779,
    "git_blob": "1310ec2f5e1eeaac6f63810f1c6fe8f90ba2bab2",
    "mode": 420,
    "path": "tools/author_linux_kstrto32_v1.py",
    "sha256": "19babd6f6f396ae80c9771fa50f2a7fcad56b7280cf69dae0c24d8983f6ab1eb"
  },
  {
    "bytes": 4938,
    "git_blob": "860a103d75e29546ada27d52e409179086be2722",
    "mode": 420,
    "path": "compatibility/native-linux-kstrto32-v1-abi.json",
    "sha256": "45483e5ceb3afbc64732fb53be185a511c5659661e3401aba1dea2e9eeb80f50"
  },
  {
    "bytes": 10497,
    "git_blob": "91002b68b8e4b81d1fa0cf9eef77c8e171005a79",
    "mode": 420,
    "path": "compatibility/native-linux-kstrto32-v1-linux-source-lock.json",
    "sha256": "735b76aa1af2ffd042061f8a7f83aeead117fdf31b63ea38d237c7ef3f4bd05f"
  },
  {
    "bytes": 3074,
    "git_blob": "498f62dbfb6755e483900be4936e38c515cdede0",
    "mode": 420,
    "path": "tests/linux_kstrto32_v1_reference.py",
    "sha256": "102f7a1eafcf348d5cd8f50d46f48c621c7ce966cd174b5c47d93803564a715c"
  },
  {
    "bytes": 12494,
    "git_blob": "bc98f4e76a23825d9a14592a73882c6ba1097b1e",
    "mode": 420,
    "path": "tests/linux_kstrto32_v1_cases.py",
    "sha256": "17b88217ad77146d64cd9d70b471ff7d47ff954ef369923ee4f882a921b29b0d"
  },
  {
    "bytes": 18938,
    "git_blob": "4665d989e19b084eb3ff7979b57755acd52c75dd",
    "mode": 420,
    "path": "tests/linux_kstrto32_v1_text.py",
    "sha256": "5beeafdeb64d0424117e5014a0ece62ec3898cd4b1ce309a628310f0a585e19e"
  },
  {
    "bytes": 164772,
    "git_blob": "7c35df55f0b886b16dbb4799a3b1ff93e1486e4c",
    "mode": 420,
    "path": "tests/test_linux_kstrto32_v1.py",
    "sha256": "ce4ee9c802aa6054dccc4f0135b171107fb932d04896abdeaedc479ac8e3f0c5"
  },
  {
    "bytes": 10352,
    "git_blob": "b6e1c9b2b3522f98d56101989209f5bddd031f1d",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_native_adapter/linux_kstrtoll_native_cases.py.txt",
    "sha256": "0707eedd545ebc2164af4d7181e76fbd7101af96bcf70db0a7c1347232a24aba"
  },
  {
    "bytes": 47441,
    "git_blob": "4e7f845846f6120a7f975a2d3f43f39d2996842b",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_native_adapter/test_linux_kstrtoll_native_cases.py.txt",
    "sha256": "057062213efc7fdfeebf23e111bc6b4f1183b3b9e953240dbd63acd2a9b53bc0"
  },
  {
    "bytes": 10120,
    "git_blob": "260e81750ec351e195ef44fe93aa4e989681fb17",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_native_adapter/linux_kstrtoull_native_cases.py.txt",
    "sha256": "d6fe99cc1152e0083abe7f3087411640df6cfca454f583b186f0397a579a9466"
  },
  {
    "bytes": 35353,
    "git_blob": "f6df73f77c0b5dabd8e291a8562d8edcdc39b21e",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_native_adapter/test_linux_kstrtoull_native_cases.py.txt",
    "sha256": "390bb13bcae329f1caddf98152502770dbd6a6c1bc30be4c320d6579ce70fad0"
  },
  {
    "bytes": 14565,
    "git_blob": "f00a05e0776ce3ad272e16e8a993bb65510316b0",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_native_adapter/unsigned-to-signed-adapter-whole-inverse.json",
    "sha256": "d13bb5b811dc3059f074e510f52b80f7eccc1e43a5d273ced9ce051da3bc9fdd"
  },
  {
    "bytes": 53661,
    "git_blob": "b59b75cf7ed4d3f7cb8dbcb33aa1b91f17467f9c",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_native_adapter/linux_time64_native.a44a18c3.py.txt",
    "sha256": "b740686d01cc6360e5acce8ddb2581ef683e58d3d72e407cfe043d1ffd482fee"
  },
  {
    "bytes": 31673,
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_native_adapter/linux_time64_native_static.py.txt",
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07"
  },
  {
    "bytes": 21494,
    "git_blob": "b476715fb62efca8337f5757bfa9132cae26c112",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_native_adapter/adapter-whole-inverse.json",
    "sha256": "03beff0bf6acff4f118532dd0cd8ac6a3a58848c95903e490c34bd47cf17ac58"
  },
  {
    "bytes": 4725,
    "git_blob": "54ca2c101a88cdd3fb53e6fc8644190faabe1e58",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_native_adapter/private-runner-proposal.json",
    "sha256": "581533451295999e6cb79432a2481fcfdd32d6819d2704555f58b85eb4c7ca85"
  },
  {
    "bytes": 8402,
    "git_blob": "f8cd4ae4641349a339b785fe22cd1b36843e98f4",
    "mode": 420,
    "path": "tests/fixtures/linux_kstrto32_native_adapter/core-source-expected-inputs.json",
    "sha256": "a2a3493aa3b5f7885b70bca555697fa7312970819babf7ee84bf6ecac0959e3d"
  }
]'''))


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob_sha": git_blob(raw)}


def read_frozen(pin):
    relative = Path(pin["path"])
    assert not relative.is_absolute() and ".." not in relative.parts
    path = ROOT / relative
    assert path.resolve(strict=True) == path
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    raw = path.read_bytes()
    after = path.lstat()
    for field in ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns"):
        assert getattr(before, field) == getattr(after, field)
    assert len(raw) == pin["bytes"] == before.st_size
    assert hashlib.sha256(raw).hexdigest() == pin["sha256"]
    assert git_blob(raw) == pin["git_blob"]
    assert stat.S_IMODE(before.st_mode) == pin["mode"]
    return raw


def assignment(text, name):
    found = [node.value for node in ast.parse(text).body
             if isinstance(node, ast.Assign) and any(
                 isinstance(target, ast.Name) and target.id == name
                 for target in node.targets)]
    assert len(found) == 1
    return found[0]


def literal(text, name):
    return ast.literal_eval(assignment(text, name))


def json_literal(text, name):
    node = assignment(text, name)
    assert isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    assert isinstance(node.func.value, ast.Name) and node.func.value.id == "json"
    assert node.func.attr == "loads" and len(node.args) == 1 and not node.keywords
    return json.loads(ast.literal_eval(node.args[0]))


def functions(text):
    return {node.name: ast.get_source_segment(text, node)
            for node in ast.parse(text).body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def apply_edits(text, edits, reverse=False):
    for edit in reversed(edits) if reverse else edits:
        offset = edit["position"]
        before, after = (edit["new"], edit["old"]) if reverse else (
            edit["old"], edit["new"])
        assert type(offset) is int and 0 <= offset <= len(text)
        assert text[offset:offset + len(before)] == before
        text = text[:offset] + after + text[offset + len(before):]
    return text


def typed_value(value):
    if type(value) is dict:
        return ("dict", tuple((key, typed_value(item))
                              for key, item in sorted(value.items())))
    if type(value) in (list, tuple):
        return (type(value).__name__, tuple(map(typed_value, value)))
    return (type(value).__name__, value)


def row(captured=b"42\0", base=10, output=source_cases.POISON, label="independent",
        *, entry=reference.UNSIGNED_EXPORT):
    return {"id": label, "entry": entry, "output_index": 2,
            "args": adapter.clone_args((captured, base, output))}


def guard(index, side, length):
    return bytes((101 + index * 19 + side * 73 + offset * 31) & 255
                 for offset in range(length))


def synthetic_observation(case, alignment):
    assert type(alignment) is int and alignment in range(8)
    args = adapter.clone_args(case["args"])
    status, expected = adapter.expected(case)
    roots = []
    for index in (0, 2):
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        before, after = bytes(args[index]), bytes(expected[index])
        roots.append({"index": index, "view_offset": 32 + alignment,
                      "length": len(before),
                      "before_hex": (prefix + before + suffix).hex(),
                      "after_hex": (prefix + after + suffix).hex()})
    return {"kind": "synthetic-adapter-data", "id": case["id"],
            "entry": case["entry"], "offset": alignment, "raw_base": args[1],
            "captured_hex": args[0].hex(), "output_index": 2,
            "result": status, "roots": roots, "machine_calls": 0}


def check_synthetic(case, observation):
    """Independent complete-byte check; reject bool-as-int and masked words."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset", "raw_base",
                                "captured_hex", "output_index", "result",
                                "roots", "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert observation["kind"] == "synthetic-adapter-data"
    assert observation["id"] == case["id"] and observation["entry"] == case["entry"]
    assert type(observation["entry"]) is str and observation["entry"] in reference.EXPORTS
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    assert type(observation["raw_base"]) is int and observation["raw_base"] == args[1]
    assert observation["captured_hex"] == args[0].hex()
    assert type(observation["output_index"]) is int and observation["output_index"] == 2
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    status, output = reference.oracle(case["entry"], args[0], args[1], bytes(args[2]))
    assert type(observation["result"]) is int and observation["result"] == status
    assert 0 <= observation["result"] <= MASK
    roots = observation["roots"]
    assert type(roots) is list and len(roots) == 2
    for expected_index, root in zip((0, 2), roots):
        assert type(root) is dict and set(root) == {
            "index", "view_offset", "length", "before_hex", "after_hex"}
        assert type(root["index"]) is int and root["index"] == expected_index
        assert type(root["view_offset"]) is int and root["view_offset"] == 32 + alignment
        before = bytes(args[expected_index])
        after = before if expected_index == 0 else output
        assert type(root["length"]) is int and root["length"] == len(before)
        prefix, suffix = guard(expected_index, 0, 32 + alignment), guard(expected_index, 1, 32)
        assert root["before_hex"] == (prefix + before + suffix).hex()
        assert root["after_hex"] == (prefix + after + suffix).hex()
    return status


class AdapterControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {pin["path"]: read_frozen(pin) for pin in FROZEN_INPUTS}
        cls.original = source_cases.selected_cases()
        cls.cases = adapter.selected_cases()
        cls.abi = json.loads(cls.raw["compatibility/native-linux-kstrto32-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-kstrto32-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_kstrto32_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_whole_sources_and_exact_abi(self):
        self.assertEqual(len(FROZEN_INPUTS), 18)
        self.assertEqual(len({pin["path"] for pin in FROZEN_INPUTS}), 18)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (2, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 7, "blocks": 90, "instructions": 378})
        self.assertEqual(tuple(export["name"] for export in abi["exports"]), reference.EXPORTS)
        for export in abi["exports"]:
            self.assertEqual(export["parameter_codes"], [6, 1, 7])
            self.assertEqual((export["scalar_register_words"], export["result_code"],
                              export["effect_mask"], export["metadata_contract"]), (5, 1, 14, 1))
        self.assertEqual(32 + 320 * len(abi["exports"]), 672)
        self.assertEqual(abi["output"]["bytes"], 4)
        self.assertEqual(abi["output"]["ranges"], {
            reference.UNSIGNED_EXPORT: {"minimum": "0", "maximum": "4294967295"},
            reference.SIGNED_EXPORT: {"minimum": "-2147483648", "maximum": "2147483647"}})
        self.assertEqual(abi["output"]["layout"], [{
            "name": "unsigned_int_or_signed_int_twos_complement_bits", "offset": 0, "bytes": 4}])
        self.assertEqual(abi["output"]["failure_return_u64"],
                         {"invalid": str(reference.EINVAL), "range": str(reference.ERANGE)})
        self.assertTrue(abi["input_is_readonly"] and abi["failure_preserves_entire_output_root"])
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertEqual(abi["source_identity"], {
            "bytes": len(self.raw[abi["source"]]),
            "sha256": hashlib.sha256(self.raw[abi["source"]]).hexdigest(),
            "git_blob": git_blob(self.raw[abi["source"]])})
        original_controls = ast.parse(self.raw["tests/test_linux_kstrto32_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original_controls)), 22)

    def test_02_all_original_cases_fields_and_order(self):
        self.assertEqual(len(self.original), 18670)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 18670)
        self.assertEqual(Counter(case["entry"] for case in self.cases), {
            reference.UNSIGNED_EXPORT: 9330, reference.SIGNED_EXPORT: 9340})
        for original, case in zip(self.original, self.cases):
            self.assertEqual({key: case[key] for key in vars(original)}, vars(original))
            self.assertEqual(set(vars(original)), {"name", "entry", "captured", "raw_base", "output"})
            self.assertEqual(case["id"], original.name)
            self.assertEqual(case["entry"], original.entry)
            self.assertEqual(case["origin"], "original-kstrto32-source-corpus")
            self.assertIs(type(case["output_index"]), int)
            self.assertEqual(case["output_index"], 2)
            self.assertEqual(case["args"], (original.captured, original.raw_base,
                                            bytearray(original.output)))
            self.assertIs(type(case["args"][0]), bytes)
            self.assertIs(type(case["args"][1]), int)
            self.assertIs(type(case["args"][2]), bytearray)
        self.assertTrue(any(case["args"][1] > (1 << 32) for case in self.cases))
        self.assertTrue(any(len(case["args"][0]) == 0 for case in self.cases))
        self.assertTrue(any(len(case["args"][0]) == 4097 for case in self.cases))
        self.assertTrue(any(len(case["args"][2]) == 4096 for case in self.cases))

    def test_03_expected_uses_independent_model_and_keeps_source_rows(self):
        for original, case in zip(self.original, self.cases):
            before = deepcopy(case)
            status, complete = reference.oracle(original.entry, original.captured,
                                                original.raw_base, original.output)
            got, roots = adapter.expected(case)
            self.assertIs(type(got), int)
            self.assertEqual(got, status)
            self.assertEqual(roots, (original.captured, original.raw_base, bytearray(complete)))
            self.assertIsNot(roots[2], case["args"][2])
            self.assertEqual(case, before)
            if status:
                self.assertEqual(bytes(roots[2]), original.output)

    def test_04_full_eight_offset_synthetic_matrix(self):
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        self.assertEqual(OBSERVATIONS, [])
        statuses, entries, spans = Counter(), Counter(), Counter()
        for case in self.cases:
            for alignment in adapter.PLANNED_ALIGNMENTS:
                observation = synthetic_observation(case, alignment)
                statuses[check_synthetic(case, observation)] += 1
                entries[case["entry"]] += 1
                spans[case["entry"]] += sum(len(bytes.fromhex(root["after_hex"]))
                                            for root in observation["roots"])
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 149360)
        self.assertEqual(sum(statuses.values()), 149360)
        self.assertEqual(set(statuses), {0, reference.EINVAL, reference.ERANGE})
        self.assertEqual(entries, {reference.UNSIGNED_EXPORT: 74640, reference.SIGNED_EXPORT: 74720})
        self.assertEqual(spans, {reference.UNSIGNED_EXPORT: 13407288,
                                reference.SIGNED_EXPORT: 13419616})
        self.assertEqual(sum(spans.values()), 26826904)
        self.assertEqual({item["offset"] for item in OBSERVATIONS}, set(range(8)))
        self.assertTrue(all(item["machine_calls"] == 0 for item in OBSERVATIONS))

    def test_05_fixed_literal_facts_full_words_and_priority(self):
        self.assertEqual(len(source_cases.LITERALS), 110)
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        for name, entry, captured, base, status, value in source_cases.LITERALS:
            case = row(captured, base, label="literal-" + name, entry=entry)
            expected = (source_cases.POISON if value is None else
                        (value & ((1 << 32) - 1)).to_bytes(4, "little"))
            self.assertEqual(reference.oracle(entry, captured, base, source_cases.POISON),
                             (status, expected))
            self.assertEqual(adapter.expected(case)[0], status)
            self.assertEqual(bytes(adapter.expected(case)[1][2]), expected)
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 880)
        facts = ((reference.UNSIGNED_EXPORT, b"4294967295\0", "ffffffff"),
                 (reference.SIGNED_EXPORT, b"2147483647\0", "ffffff7f"),
                 (reference.SIGNED_EXPORT, b"-2147483648\0", "00000080"))
        for entry, captured, output_hex in facts:
            case = row(captured, entry=entry)
            self.assertEqual(adapter.expected(case),
                             (0, (captured, 10, bytearray.fromhex(output_hex))))
        for entry in reference.EXPORTS:
            self.assertEqual(adapter.expected(row(b"18446744073709551616!\0", entry=entry))[0],
                             reference.ERANGE)
            self.assertEqual(adapter.expected(row(b"18446744073709551615!\0", entry=entry))[0],
                             reference.EINVAL)
            self.assertEqual(adapter.expected(row(b"4294967296!\0", entry=entry))[0],
                             reference.EINVAL)

    def test_06_raw_high32_base_aliases_remain_unmasked(self):
        for entry in reference.EXPORTS:
            for base in (0, 1, 2, 8, 10, 16, 17, (1 << 32) - 1):
                low = row(b"0\0", base, entry=entry)
                expected_status, expected_roots = adapter.expected(low)
                for high in (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                    case = row(b"0\0", high | base, entry=entry)
                    status, roots = adapter.expected(case)
                    self.assertEqual(status, expected_status)
                    self.assertEqual(bytes(roots[2]), bytes(expected_roots[2]))
                    self.assertEqual(roots[1], high | base)
                    self.assertEqual(case["args"][1], high | base)
                    observation = synthetic_observation(case, 7)
                    self.assertEqual(observation["raw_base"], high | base)
                    self.assertEqual(check_synthetic(case, observation), status)

    def test_07_first_nul_retains_complete_ignored_suffix(self):
        for entry in reference.EXPORTS:
            for suffix in (b"", b"\0", b"\xff\n", bytes(range(256)), b"\xff" * 4093):
                captured = b"42\0" + suffix
                case = row(captured, entry=entry)
                status, roots = adapter.expected(case)
                self.assertEqual((status, roots[0], bytes(roots[2])),
                                 (0, captured, (42).to_bytes(4, "little")))
                self.assertEqual(check_synthetic(case, synthetic_observation(case, 3)), 0)
            for captured in (b"", b"42", b"\0", b"0" * 4096, b"0" * 4096 + b"\0"):
                case = row(captured, entry=entry)
                status, roots = adapter.expected(case)
                self.assertEqual(status, reference.EINVAL)
                self.assertEqual(roots, case["args"])

    def test_08_shape_refusal_preserves_both_complete_roots(self):
        for entry in reference.EXPORTS:
            for length in (0, 1, 3, 5, 7, 8, 4096):
                poison = bytes((37 * index + 19) & 255 for index in range(length))
                for captured in (b"1\0", b"18446744073709551616!\0", b"", b"0" * 4097):
                    for base in (10, 17, (1 << 63) | 16):
                        case = row(captured, base, poison, entry=entry)
                        before = deepcopy(case)
                        status, roots = adapter.expected(case)
                        self.assertEqual(status, reference.EINVAL)
                        self.assertEqual(roots, case["args"])
                        self.assertEqual(case, before)
                        observation = synthetic_observation(case, 1)
                        self.assertEqual(check_synthetic(case, observation), reference.EINVAL)
                        self.assertTrue(all(root["before_hex"] == root["after_hex"]
                                            for root in observation["roots"]))

    def test_09_clone_ownership_and_strict_python_carriers(self):
        shared = bytearray(b"42\0abcde")
        args = (memoryview(shared), (1 << 63) | 10, memoryview(shared))
        cloned = adapter.clone_args(args)
        before = bytes(shared)
        self.assertEqual(cloned, (before, args[1], bytearray(before)))
        shared[:] = b"x" * len(shared)
        self.assertEqual(cloned[0], before)
        self.assertEqual(bytes(cloned[2]), before)
        cloned[2][0] ^= 1
        self.assertEqual(cloned[0], before)
        for base in (False, True, -1, 1 << 64, 1.0, "10", None):
            with self.subTest(base=repr(base)), self.assertRaises(ValueError):
                adapter.clone_args((b"1\0", base, b"12345678"))
        invalid_views = ("bytes", [1, 2], 3, None,
                         memoryview(b"12345678")[::2],
                         memoryview(b"12345678").cast("B", shape=[2, 4]),
                         memoryview(b"12345678").cast("b"))
        for bad in invalid_views:
            for index in (0, 2):
                args = [b"1\0", 10, b"12345678"]
                args[index] = bad
                with self.subTest(index=index, kind=type(bad).__name__), self.assertRaises(ValueError):
                    adapter.clone_args(args)
        for args in (None, (), (b"", 10), (b"", 10, b"", 0), {0: b"", 1: 10, 2: b""}):
            with self.assertRaises(ValueError):
                adapter.clone_args(args)
        self.assertEqual(adapter.clone_args((b"", 17, b"")), (b"", 17, bytearray()))

    def test_10_oracle_contract_refusals_are_not_normalized(self):
        for entry in reference.EXPORTS:
            good = row(entry=entry)
            for replacement in (None, (), {"entry": "other", "output_index": 2, "args": good["args"]},
                                {**good, "entry": False}, {**good, "entry": None},
                                {**good, "output_index": False}, {**good, "output_index": 1}):
                with self.assertRaises(ValueError):
                    adapter.expected(replacement)
            invalid = [(False, b"\0" * 4), (-22, b"\0" * 4), (1 << 64, b"\0" * 4),
                       (1, b"\0" * 4), (0, bytearray(4)), (0, b"\0" * 3),
                       (reference.EINVAL, b"\0" * 4), (reference.ERANGE, b"\0" * 4)]
            before = deepcopy(good)
            for answer in invalid:
                with mock.patch.object(reference, "oracle", return_value=answer):
                    with self.assertRaises(ValueError):
                        adapter.expected(good)
                self.assertEqual(good, before)
            with mock.patch.object(reference, "oracle", return_value=(0, b"")):
                with self.assertRaises(ValueError):
                    adapter.expected(row(output=b"", entry=entry))
            with mock.patch.object(reference, "oracle", side_effect=RuntimeError("model sentinel")):
                with self.assertRaisesRegex(RuntimeError, "model sentinel"):
                    adapter.expected(good)
            self.assertEqual(good, before)

    def test_11_frozen_core_is_unchanged_and_existing_discovery_alias_matches(self):
        manifest = json.loads(self.fixture("core-source-expected-inputs.json"))
        files = manifest["files"]
        self.assertEqual(len(files), 32)
        raw = {path: read_frozen({"path": path, **pin}) for path, pin in files.items()}
        core = {
            "src/linux_kstrto32_v1.hepta", "tools/author_linux_kstrto32_v1.py",
            "compatibility/native-linux-kstrto32-v1-abi.json",
            "compatibility/native-linux-kstrto32-v1-linux-source-lock.json",
            "tests/linux_kstrto32_v1_reference.py", "tests/linux_kstrto32_v1_cases.py",
            "tests/linux_kstrto32_v1_text.py", "tests/test_linux_kstrto32_v1.py",
            "docs/native-linux-kstrto32-v1.md",
        }
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(set(files), core | {pin["path"] for pin in pins})
        for path in core - {"docs/native-linux-kstrto32-v1.md"}:
            self.assertEqual(raw[path], self.raw[path])
        lock_path = "compatibility/native-linux-kstrto32-v1-linux-source-lock.json"
        self.assertEqual(self.lock["commit"], self.lock["linux"]["commit"])
        self.assertEqual(self.lock["commit"], self.abi["linux_reference"]["commit"])
        self.assertEqual(self.lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), raw[lock_path])
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         raw["compatibility/native-linux-kstrto32-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         raw["src/linux_kstrto32_v1.hepta"])
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual({path: read_frozen({"path": path, **pin})
                          for path, pin in files.items()}, raw)

    def test_12_complete_author_data_pins_and_linux_lock_rows(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 23)
        self.assertEqual(len({pin["path"] for pin in pins}), 23)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 19)
        self.assertEqual(len(self.lock["files"]), 19)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(item["commit"], self.lock["commit"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="kstrto32"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        with tempfile.TemporaryDirectory(prefix="kstrto32-pin-") as directory:
            root = Path(directory).resolve()
            path = root / "data.bin"
            raw = b"complete-pinned-data\0"
            path.write_bytes(raw)
            path.chmod(0o644)
            pin = {"path": "data.bin", "bytes": len(raw),
                   "sha256": hashlib.sha256(raw).hexdigest(),
                   "git_blob": git_blob(raw), "mode": 0o644}
            self.assertEqual(adapter._checked_pin(root, pin), path)
            for field, value in (("bytes", len(raw) + 1), ("sha256", "0" * 64),
                                 ("git_blob", "0" * 40), ("mode", 0o600),
                                 ("path", str(path)), ("path", "../data.bin")):
                with self.subTest(field=field), self.assertRaises(AssertionError):
                    adapter._checked_pin(root, {**pin, field: value})
            with self.assertRaises(FileNotFoundError):
                adapter._checked_pin(root, {**pin, "path": "missing.bin"})
            path.write_bytes(b"x" + raw[1:])
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, pin)
            path.write_bytes(raw)
            path.chmod(0o600)
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, pin)
            path.chmod(0o644)
            link = root / "link.bin"
            link.symlink_to(path)
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, {**pin, "path": "link.bin"})
            self.assertEqual(adapter._checked_pin(root, pin), path)

    def test_14_private_registration_proposal_preserves_machine_functions(self):
        proposal = json.loads(self.fixture("private-runner-proposal.json"))
        parent = self.fixture("linux_time64_native.a44a18c3.py.txt")
        self.assertEqual(identity(parent.encode()), proposal["parent_identity"])
        self.assertEqual(len(proposal["edits"]), 4)
        candidate = apply_edits(parent, proposal["edits"])
        self.assertEqual(identity(candidate.encode()), proposal["candidate_identity"])
        self.assertEqual(apply_edits(candidate, proposal["edits"], reverse=True), parent)
        old_components, new_components = literal(parent, "COMPONENTS"), literal(candidate, "COMPONENTS")
        self.assertEqual(len(old_components), 21)
        self.assertNotIn("kstrto32", old_components)
        self.assertEqual(new_components.pop("kstrto32"), "linux_kstrto32_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("kstrto32"),
                         ("linux_kstrto32_native_cases", "linux_kstrto32_native_cases"))
        self.assertEqual(new_corpus, old_corpus)
        old_functions, new_functions = functions(parent), functions(candidate)
        self.assertEqual(set(old_functions), set(new_functions))
        for name in old_functions:
            if name not in {"source_paths", "campaign_alignments"}:
                self.assertEqual(new_functions[name], old_functions[name], name)
        old_classes = {node.name: ast.get_source_segment(parent, node)
                       for node in ast.parse(parent).body if isinstance(node, ast.ClassDef)}
        new_classes = {node.name: ast.get_source_segment(candidate, node)
                       for node in ast.parse(candidate).body if isinstance(node, ast.ClassDef)}
        self.assertEqual(new_classes, old_classes)
        self.assertIn('if subject["name"] == "kstrto32":', new_functions["source_paths"])
        self.assertIn('paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))',
                      new_functions["source_paths"])
        self.assertIn('if subject.get("name") == "kstrto32":', new_functions["campaign_alignments"])
        self.assertIn("return (0, 1, 2, 3, 4, 5, 6, 7)", new_functions["campaign_alignments"])
        static = self.fixture("linux_time64_native_static.py.txt")
        self.assertEqual(git_blob(static.encode()), proposal["unchanged_static_git"])
        composition = functions(static)["composition"]
        self.assertIn("code in (1, 6, 7)", composition)
        self.assertIn("sum(1 if code == 1 else 2 for code in parameters) <= 6", composition)
        self.assertIn("kind == 2 and result == agreement == 1 and calls == 0", composition)
        self.assertIn("metadata_bytes=32 + 320 * len(records)", composition)
        self.assertEqual(sum(1 if code == 1 else 2 for code in [6, 1, 7]), 5)
        self.assertEqual(32 + 320 * len(self.abi["exports"]), 672)
        self.assertEqual(proposal["planned_cases"], 18670)
        self.assertEqual(proposal["planned_cases_by_export"],
                         {reference.UNSIGNED_EXPORT: 9330, reference.SIGNED_EXPORT: 9340})
        self.assertEqual(proposal["planned_calls"], 18670 * 8)
        self.assertEqual(proposal["planned_begin_return_events"], 18670 * 8 * 2)
        self.assertEqual(proposal["future_component_argument"], "--component kstrto32")
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)
        self.assertEqual(proposal["new_tests"], 0)
        self.assertEqual(proposal["new_native_calls"], 0)

    def test_15_synthetic_mutants_reject_full_root_and_type_changes(self):
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        for entry in reference.EXPORTS:
            case = row(b"42\0ignored\xff", (1 << 63) | 10, entry=entry)
            baseline = synthetic_observation(case, 7)
            self.assertEqual(check_synthetic(case, baseline), 0)
            mutations = []
            for index in (0, 1):
                for field, offset in (("before_hex", 0), ("after_hex", 39), ("after_hex", -1)):
                    changed = deepcopy(baseline)
                    raw = bytearray.fromhex(changed["roots"][index][field])
                    raw[offset] ^= 1
                    changed["roots"][index][field] = raw.hex()
                    mutations.append((f"root-{index}-{field}-{offset}", changed))
            fields = (("id", "corrupt"), ("entry", "wrong_export"), ("offset", 0),
                      ("offset", True), ("raw_base", 10), ("raw_base", True),
                      ("captured_hex", b"42\0".hex()), ("output_index", 0),
                      ("output_index", True), ("result", 1 << 32), ("result", False),
                      ("result", -22), ("machine_calls", 1), ("machine_calls", False))
            for number, (field, value) in enumerate(fields):
                changed = deepcopy(baseline)
                changed[field] = value
                mutations.append((f"field-{number}-{field}", changed))
            changed = deepcopy(baseline)
            changed["roots"].pop()
            mutations.append(("missing-root", changed))
            changed = deepcopy(baseline)
            changed["roots"].reverse()
            mutations.append(("reordered-roots", changed))
            changed = deepcopy(baseline)
            changed["roots"][1]["index"] = 0
            mutations.append(("duplicate-index", changed))
            changed = deepcopy(baseline)
            changed["roots"][0]["index"] = False
            mutations.append(("bool-root-index", changed))
            changed = deepcopy(baseline)
            changed["roots"][0]["view_offset"] -= 1
            mutations.append(("wrong-view-offset", changed))
            changed = deepcopy(baseline)
            changed["roots"][1]["length"] = 7
            mutations.append(("wrong-view-length", changed))
            changed = deepcopy(baseline)
            changed["roots"][0]["after_hex"] = changed["roots"][0]["after_hex"][:-2]
            mutations.append(("short-complete-input", changed))
            changed = deepcopy(baseline)
            changed["roots"][1]["after_hex"] += "00"
            mutations.append(("long-complete-output", changed))
            changed = deepcopy(baseline)
            changed["entry"] = next(other for other in reference.EXPORTS if other != entry)
            mutations.append(("other-valid-export-same-result-bits", changed))
            self.assertEqual(len(mutations), 29)
            for name, changed in mutations:
                with self.subTest(entry=entry, name=name):
                    self.assertNotEqual(typed_value(changed), typed_value(baseline))
                    with self.assertRaises(AssertionError):
                        check_synthetic(case, changed)
                REFUSAL_OBSERVATIONS.append({
                    "name": name, "entry": entry, "kind": "synthetic-record-refusal",
                    "before": baseline, "mutation": changed, "machine_calls": 0})
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 58)

    def test_16_adapter_whole_inverse_and_import_boundary(self):
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_kstrtoll_native_cases.py.txt")
        self.assertEqual(len(proof["edits"]), 6)
        self.assertEqual(identity(parent.encode()), proof["parent_identity"])
        self.assertEqual(identity(self.adapter_source.encode()), proof["current_identity"])
        self.assertEqual(apply_edits(parent, proof["edits"]), self.adapter_source)
        self.assertEqual(apply_edits(self.adapter_source, proof["edits"], reverse=True), parent)
        unsigned = self.fixture("linux_kstrtoull_native_cases.py.txt")
        lineage_text = self.fixture("unsigned-to-signed-adapter-whole-inverse.json")
        lineage = json.loads(lineage_text)
        self.assertEqual(identity(unsigned.encode()), lineage["parent_identity"])
        self.assertEqual(identity(parent.encode()), lineage["current_identity"])
        self.assertEqual(len(lineage["edits"]), 8)
        self.assertEqual(apply_edits(unsigned, lineage["edits"]), parent)
        self.assertEqual(apply_edits(parent, lineage["edits"], reverse=True), unsigned)
        self.assertTrue(lineage["parent_status"].startswith("UNEXECUTED_SOURCE_CANDIDATE"))
        self.assertEqual(git_blob(lineage_text.encode()),
                         proof["unsigned_ancestor"]["complete_parent_to_signed_proof"]["git_blob"])
        for name in ("clone_args", "_checked_pin"):
            self.assertEqual(functions(parent)[name], functions(self.adapter_source)[name], name)
            self.assertEqual(functions(unsigned)[name], functions(self.adapter_source)[name], name)
        imports = set()
        for node in ast.walk(ast.parse(self.adapter_source)):
            if isinstance(node, ast.Import):
                imports.update(item.name for item in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.add(node.module)
        self.assertEqual(imports, {"__future__", "hashlib", "json", "pathlib", "stat",
                                   "linux_kstrto32_v1_cases", "linux_kstrto32_v1_reference"})
        self.assertEqual(adapter.COMPONENT, "kstrto32")
        self.assertEqual(adapter.EXPORTS, reference.EXPORTS)
        self.assertEqual(len(adapter.EXPORTS), 2)
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        parent_controls = self.fixture("test_linux_kstrtoll_native_cases.py.txt")
        unsigned_controls = self.fixture("test_linux_kstrtoull_native_cases.py.txt")
        current_controls = Path(__file__).read_text()
        old_functions, new_functions = functions(parent_controls), functions(current_controls)
        self.assertEqual(set(old_functions), set(new_functions))
        for name in old_functions:
            if name not in {"row", "check_synthetic"}:
                self.assertEqual(new_functions[name], old_functions[name], name)
        method_maps = []
        for text in (unsigned_controls, parent_controls, current_controls):
            classes = [node for node in ast.parse(text).body
                       if isinstance(node, ast.ClassDef) and node.name == "AdapterControls"]
            self.assertEqual(len(classes), 1)
            method_maps.append({
                node.name: ast.get_source_segment(text, node) for node in classes[0].body
                if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")})
        oldest, old_methods, new_methods = method_maps
        self.assertEqual(tuple(map(len, method_maps)), (16, 19, 22))
        name = "test_09_clone_ownership_and_strict_python_carriers"
        self.assertEqual(new_methods[name], old_methods[name])
        self.assertEqual(new_methods[name], oldest[name])
        expected_names = set(old_methods)
        expected_names.remove("test_11_discovery_alias_is_exact_and_all_old_fields_survive")
        expected_names.add("test_11_frozen_core_is_unchanged_and_existing_discovery_alias_matches")
        expected_names.update({
            "test_20_exact_entry_oracle_route_and_strict_entry_carriers",
            "test_21_four_byte_publication_full_guards_and_shape_refusals",
            "test_22_original_case_fields_entry_and_carrier_admission"})
        self.assertEqual(set(new_methods), expected_names)

    def test_17_signed_result_bits_zero_min_max_and_owned_output(self):
        # These complete four-byte patterns are literal facts, not oracle output.
        facts = (
            ("negative-zero", b"-0\0", "00000000"),
            ("positive-zero", b"+0\0", "00000000"),
            ("plain-zero", b"0\0", "00000000"),
            ("negative-one", b"-1\0", "ffffffff"),
            ("signed-maximum", b"2147483647\0", "ffffff7f"),
            ("signed-minimum", b"-2147483648\0", "00000080"),
            ("negative-forty-two", b"-42\0", "d6ffffff"),
        )
        self.assertEqual(DOMAIN_OBSERVATIONS, [])
        start = len(DOMAIN_OBSERVATIONS)
        for name, captured, output_hex in facts:
            expected = bytes.fromhex(output_hex)
            case = row(captured, (1 << 63) | 10, label="signed-bits-" + name,
                       entry=reference.SIGNED_EXPORT)
            before = deepcopy(case)
            status, roots = adapter.expected(case)
            self.assertIs(type(status), int)
            self.assertEqual(status, 0)
            self.assertEqual(bytes(roots[2]), expected)
            self.assertEqual(roots[:2], case["args"][:2])
            self.assertIsNot(roots[2], case["args"][2])
            self.assertEqual(case, before)
            self.assertEqual(reference.oracle(case["entry"], captured, case["args"][1],
                                              source_cases.POISON), (0, expected))
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), 0)
                self.assertEqual(observation["roots"][0]["before_hex"],
                                 observation["roots"][0]["after_hex"])
                DOMAIN_OBSERVATIONS.append({
                    "group": "signed-bits", "name": name, "literal_status": 0,
                    "literal_output_hex": output_hex, "observation": observation,
                    "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS) - start, 56)

    def test_18_unsigned_overflow_then_tail_then_signed_range(self):
        signed, unsigned = reference.SIGNED_EXPORT, reference.UNSIGNED_EXPORT
        facts = (
            (signed, "positive64-range", b"9223372036854775808\0", reference.ERANGE),
            (signed, "positive64-tail-before-range", b"9223372036854775808!\0", reference.EINVAL),
            (signed, "negative64-range", b"-9223372036854775809\0", reference.ERANGE),
            (signed, "negative64-tail-before-range", b"-9223372036854775809!\0", reference.EINVAL),
            (signed, "unsigned-max-range", b"18446744073709551615\0", reference.ERANGE),
            (signed, "unsigned-max-tail", b"18446744073709551615!\0", reference.EINVAL),
            (signed, "unsigned-overflow-before-tail", b"18446744073709551616!\0", reference.ERANGE),
            (signed, "negative-overflow-before-tail", b"-18446744073709551616!\0", reference.ERANGE),
            (signed, "negative-min-tail", b"-9223372036854775808!\0", reference.EINVAL),
            (signed, "second-sign-before-any-digit", b"-+18446744073709551616!\0", reference.EINVAL),
            (signed, "positive32-range", b"2147483648\0", reference.ERANGE),
            (signed, "positive32-tail-before-range", b"2147483648!\0", reference.EINVAL),
            (signed, "negative32-range", b"-2147483649\0", reference.ERANGE),
            (signed, "negative32-tail-before-range", b"-2147483649!\0", reference.EINVAL),
            (unsigned, "unsigned32-range", b"4294967296\0", reference.ERANGE),
            (unsigned, "unsigned32-tail-before-range", b"4294967296!\0", reference.EINVAL),
            (unsigned, "unsigned64-range", b"18446744073709551615\0", reference.ERANGE),
            (unsigned, "unsigned64-tail-before-range", b"18446744073709551615!\0", reference.EINVAL),
            (unsigned, "unsigned64-overflow-before-tail", b"18446744073709551616!\0", reference.ERANGE),
            (unsigned, "minus-grammar-before-overflow", b"-18446744073709551616!\0", reference.EINVAL),
        )
        self.assertEqual(len(facts), 20)
        start = len(DOMAIN_OBSERVATIONS)
        for entry, name, captured, status in facts:
            case = row(captured, 10, label="priority-" + name, entry=entry)
            before = deepcopy(case)
            expected = (status, (captured, 10, bytearray(source_cases.POISON)))
            self.assertEqual(adapter.expected(case), expected)
            self.assertIs(type(adapter.expected(case)[0]), int)
            self.assertEqual(reference.oracle(entry, captured, 10, source_cases.POISON),
                             (status, source_cases.POISON))
            self.assertEqual(case, before)
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                self.assertTrue(all(root["before_hex"] == root["after_hex"]
                                    for root in observation["roots"]))
                DOMAIN_OBSERVATIONS.append({
                    "group": "error-priority", "name": name, "entry": entry,
                    "literal_status": status, "literal_output_hex": source_cases.POISON.hex(),
                    "observation": observation, "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS) - start, 160)

    def test_19_signed_grammar_nul_and_full_radix_aliases(self):
        signed, unsigned = reference.SIGNED_EXPORT, reference.UNSIGNED_EXPORT
        facts = (
            (signed, "negative-hex", b"-0XfF\0ignored\xff", 0, 0, "01ffffff"),
            (signed, "negative-octal-lf", b"-077\n\0ignored\xff", 0, 0, "c1ffffff"),
            (signed, "base-one-negative-zero", b"-000\n\0", 1, 0, "00000000"),
            (signed, "base-one-nonzero", b"-01\0", 1, reference.EINVAL, None),
            (signed, "minus-plus", b"-+1\0", 10, reference.EINVAL, None),
            (signed, "first-nul-negative-suffix", b"-42\0+garbage\n\xff", 10, 0, "d6ffffff"),
            (unsigned, "base-one-plus-zero", b"+000\n\0", 1, 0, "00000000"),
            (unsigned, "minus-zero-grammar", b"-0\0", 10, reference.EINVAL, None),
            (unsigned, "first-nul-positive-suffix", b"42\0-garbage\n\xff", 10, 0, "2a000000"),
            (unsigned, "unsigned32-hex-maximum", b"0xffffffff\0\xff", 0, 0, "ffffffff"),
        )
        self.assertEqual(len(facts), 10)
        start = len(DOMAIN_OBSERVATIONS)
        for entry, name, captured, low_base, status, output_hex in facts:
            expected = source_cases.POISON if output_hex is None else bytes.fromhex(output_hex)
            for high in (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                raw_base = high | low_base
                case = row(captured, raw_base, label=f"grammar-{name}-{high}", entry=entry)
                before = deepcopy(case)
                got, roots = adapter.expected(case)
                self.assertIs(type(got), int)
                self.assertEqual((got, roots[0], roots[1], bytes(roots[2])),
                                 (status, captured, raw_base, expected))
                self.assertEqual(reference.oracle(entry, captured, raw_base, source_cases.POISON),
                                 (status, expected))
                self.assertEqual(case, before)
                for alignment in range(8):
                    observation = synthetic_observation(case, alignment)
                    self.assertEqual(check_synthetic(case, observation), status)
                    self.assertEqual(observation["raw_base"], raw_base)
                    self.assertEqual(observation["captured_hex"], captured.hex())
                    self.assertEqual(observation["roots"][0]["before_hex"],
                                     observation["roots"][0]["after_hex"])
                    if status:
                        self.assertEqual(observation["roots"][1]["before_hex"],
                                         observation["roots"][1]["after_hex"])
                    DOMAIN_OBSERVATIONS.append({
                        "group": "grammar", "name": name, "entry": entry, "literal_status": status,
                        "literal_output_hex": expected.hex(), "observation": observation,
                        "machine_calls": 0})
        self.assertEqual(len(DOMAIN_OBSERVATIONS) - start, 320)
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 536)



    def test_20_exact_entry_oracle_route_and_strict_entry_carriers(self):
        for entry in reference.EXPORTS:
            captured, raw_base = b"42\0\xff+tail", (1 << 63) | (1 << 32) | 10
            case = row(captured, raw_base, entry=entry)
            before = deepcopy(case)
            with mock.patch.object(adapter.source_reference, "oracle",
                                   return_value=(0, bytes.fromhex("2a000000"))) as oracle:
                status, args = adapter.expected(case)
                oracle.assert_called_once_with(entry, captured, raw_base, source_cases.POISON)
            self.assertIs(type(status), int)
            self.assertEqual(status, 0)
            self.assertEqual(args[:2], (captured, raw_base))
            self.assertEqual(bytes(args[2]), bytes.fromhex("2a000000"))
            self.assertIsNot(args[2], case["args"][2])
            self.assertEqual(case, before)
        class EntrySubclass(str):
            pass
        for entry in ("wrong", False, None, 0, EntrySubclass(reference.SIGNED_EXPORT)):
            case = row(entry=entry)
            with mock.patch.object(adapter.source_reference, "oracle") as oracle:
                with self.assertRaises(ValueError):
                    adapter.expected(case)
                oracle.assert_not_called()

    def test_21_four_byte_publication_full_guards_and_shape_refusals(self):
        facts = (
            (reference.UNSIGNED_EXPORT, b"0x01020304\0\xff", "04030201"),
            (reference.SIGNED_EXPORT, b"0x01020304\0\xff", "04030201"),
            (reference.SIGNED_EXPORT, b"-0x01020304\0\xff", "fcfcfdfe"),
            (reference.UNSIGNED_EXPORT, b"0xffffffff\0\xff", "ffffffff"),
        )
        start = len(DOMAIN_OBSERVATIONS)
        for number, (entry, captured, output_hex) in enumerate(facts):
            case = row(captured, 1 << 63, label=f"four-byte-{number}", entry=entry)
            expected = bytes.fromhex(output_hex)
            self.assertEqual(reference.oracle(entry, captured, 1 << 63, source_cases.POISON),
                             (0, expected))
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), 0)
                input_root, output_root = observation["roots"]
                self.assertEqual(input_root["before_hex"], input_root["after_hex"])
                before = bytes.fromhex(output_root["before_hex"])
                after = bytes.fromhex(output_root["after_hex"])
                offset = output_root["view_offset"]
                self.assertEqual(output_root["length"], 4)
                self.assertEqual(after[:offset], before[:offset])
                self.assertEqual(after[offset:offset + 4], expected)
                self.assertEqual(after[offset + 4:], before[offset + 4:])
                DOMAIN_OBSERVATIONS.append({
                    "group": "four-byte-publication", "name": case["id"], "entry": entry,
                    "literal_status": 0, "literal_output_hex": output_hex,
                    "observation": observation, "machine_calls": 0})
                for length in (3, 5):
                    output = bytes((index * 59 + 17) & 255 for index in range(length))
                    bad = row(captured, 1 << 63, output, entry=entry)
                    refused = synthetic_observation(bad, alignment)
                    self.assertEqual(check_synthetic(bad, refused), reference.EINVAL)
                    self.assertTrue(all(root["before_hex"] == root["after_hex"]
                                        for root in refused["roots"]))
        self.assertEqual(len(DOMAIN_OBSERVATIONS) - start, 32)
        self.assertEqual(len(DOMAIN_OBSERVATIONS), 568)

    def test_22_original_case_fields_entry_and_carrier_admission(self):
        class Original:
            pass
        for entry in reference.EXPORTS:
            fields = {"name": "field-contract", "entry": entry, "captured": b"42\0tail\xff",
                      "raw_base": (1 << 63) | 10, "output": source_cases.POISON}
            original = Original()
            vars(original).update(fields)
            with mock.patch.object(adapter.source_cases, "selected_cases",
                                   return_value=(original,)):
                rows = adapter.selected_cases()
            self.assertEqual(len(rows), 1)
            got = rows[0]
            self.assertEqual({name: got[name] for name in fields}, fields)
            self.assertEqual(got["args"], (fields["captured"], fields["raw_base"],
                                           bytearray(fields["output"])))
            self.assertEqual(got["entry"], entry)
            self.assertEqual(got["output_index"], 2)
            self.assertIs(type(got["args"][2]), bytearray)
            self.assertEqual(vars(original), fields)
            bad_fields = (
                ("extra", {**fields, "unexpected": 0}),
                ("missing", {key: value for key, value in fields.items() if key != "entry"}),
                ("other-entry", {**fields, "entry": "wrong"}),
                ("bool-entry", {**fields, "entry": False}),
                ("null-entry", {**fields, "entry": None}),
                ("mutable-original-input", {**fields, "captured": bytearray(fields["captured"])}),
                ("mutable-original-output", {**fields, "output": bytearray(fields["output"])}),
                ("bool-radix", {**fields, "raw_base": False}),
                ("negative-radix", {**fields, "raw_base": -1}),
                ("overwide-radix", {**fields, "raw_base": 1 << 64}),
            )
            for name, values in bad_fields:
                bad = Original()
                vars(bad).update(deepcopy(values))
                before = deepcopy(vars(bad))
                with self.subTest(entry=entry, name=name):
                    with mock.patch.object(adapter.source_cases, "selected_cases",
                                           return_value=(bad,)):
                        with self.assertRaises(ValueError):
                            adapter.selected_cases()
                self.assertEqual(vars(bad), before)


if __name__ == "__main__":
    unittest.main()
