#!/usr/bin/env python3
"""Pure data/ABI controls for the bounded kstrtoull ordinary-case adapter.

No HIA interpreter, author, generic native runner, ctypes or process is imported.
Synthetic observations contain byte arrays and relative offsets, never addresses.
The original fourteen source controls are pinned as data and are not rerun here.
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
import linux_kstrtoull_native_cases as adapter
import linux_kstrtoull_v1_cases as source_cases
import linux_kstrtoull_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_kstrtoull_native_adapter/"
MASK = (1 << 64) - 1
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
FROZEN_INPUTS = tuple(json.loads(r'''[
  {
    "path": "src/linux_kstrtoull_v1.hepta",
    "bytes": 14965,
    "sha256": "7f530550a77915c3ee650f1bcb90d17386ec726aa3956e9d4c9cc40246454f88",
    "git_blob": "a87252559eed7a75df1cb85fc1a9c509abd03924",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-kstrtoull-v1-abi.json",
    "bytes": 3448,
    "sha256": "85f117cdb4a04e3eab98f3b3d66cf8543bd388e7367e7abf283611c1e4e0669b",
    "git_blob": "73f4f7d9951255606b1af18b46c81cd511d69c8c",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-kstrtoull-v1-linux-source-lock.json",
    "bytes": 8758,
    "sha256": "5baa7aa1d56622c183d668bf1ec315aa63ff3029ae6088b603900e6da6427503",
    "git_blob": "908f202ec96af17ad02593e919efea0d87ded2ee",
    "mode": 420
  },
  {
    "path": "tools/author_linux_kstrtoull_v1.py",
    "bytes": 39808,
    "sha256": "7062803d07bf77a3ab284c8aa265c95c658403e608ea1531ef90b559dfa4c3e1",
    "git_blob": "fa5a0e2dfe90c447ff295cb28a6b7b33eca313e6",
    "mode": 420
  },
  {
    "path": "tests/linux_kstrtoull_v1_reference.py",
    "bytes": 2340,
    "sha256": "ccfeef01774335781ff44746692d8f9e308f9f0fe1c8c507044726d6a6c0d1aa",
    "git_blob": "fb81c63d6e03db5d50895d2773ffc927941b5a80",
    "mode": 420
  },
  {
    "path": "tests/linux_kstrtoull_v1_cases.py",
    "bytes": 5370,
    "sha256": "e91ab87bdfcb6b1ee276c82df82662b57c22b695e161a119a6076b845afd4597",
    "git_blob": "dff405fcf80950256b6f8c39ddb877729ec34546",
    "mode": 420
  },
  {
    "path": "tests/linux_kstrtoull_v1_text.py",
    "bytes": 18285,
    "sha256": "8306afd641b764dc4e60ef1a5d5e84fff49334a5f74d66c60070f4ae6693f654",
    "git_blob": "62f83a92a418104e354504fdd6a48ee9caddffc3",
    "mode": 420
  },
  {
    "path": "tests/test_linux_kstrtoull_v1.py",
    "bytes": 45925,
    "sha256": "f50d5e8e5ae43a5b8f2a0a903814586fa2839d0abca8620b8fc5e86a834a882b",
    "git_blob": "437f663c1cb5e7adf06d22992b7b97319d4e322a",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtoull_native_adapter/linux_jiffies64_to_units_hz_native_cases.py.txt",
    "bytes": 9671,
    "sha256": "a5d253b4dcaf1775dac0345c48bf70a3e59f329db37016a673aa73d07f8adad0",
    "git_blob": "75763598e0eb92ed1a69fed19ef0d7e222d4fbc8",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtoull_native_adapter/linux_time64_native.ff014bc0.py.txt",
    "bytes": 53661,
    "sha256": "b740686d01cc6360e5acce8ddb2581ef683e58d3d72e407cfe043d1ffd482fee",
    "git_blob": "b59b75cf7ed4d3f7cb8dbcb33aa1b91f17467f9c",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtoull_native_adapter/linux_time64_native_static.py.txt",
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtoull_native_adapter/adapter-whole-inverse.json",
    "bytes": 20565,
    "sha256": "64f9fd16b38b1d19537f4f0393f95b15fa09ca9dec9a3085dd9934b5cdd3c77f",
    "git_blob": "be6c38ed3cc8592ee8f6790d2ed0148d4c38c4dd",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtoull_native_adapter/discovery-alias-whole-inverse.json",
    "bytes": 2389,
    "sha256": "18c122b78fae7290215d7eab6202e32630f76c41a84db559ce61d1dcbefb4a3c",
    "git_blob": "a17eafb56b2cd3ac66dddadd12c4900f1dedb5d6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtoull_native_adapter/private-runner-proposal.json",
    "bytes": 2761,
    "sha256": "f678a0dfb4bf6edac2f27cd9a6e544be1744d631ffa556c8e69606173ab8df4f",
    "git_blob": "c67f62a7298c6c39e595a22a41bbc17d70b109f9",
    "mode": 420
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


def row(captured=b"42\0", base=10, output=source_cases.POISON, label="independent"):
    return {"id": label, "entry": reference.EXPORT, "output_index": 2,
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
    assert observation["id"] == case["id"] and observation["entry"] == reference.EXPORT
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    assert type(observation["raw_base"]) is int and observation["raw_base"] == args[1]
    assert observation["captured_hex"] == args[0].hex()
    assert type(observation["output_index"]) is int and observation["output_index"] == 2
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    status, output = reference.oracle(args[0], args[1], bytes(args[2]))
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
        cls.abi = json.loads(cls.raw["compatibility/native-linux-kstrtoull-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-kstrtoull-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_kstrtoull_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_whole_sources_and_exact_abi(self):
        self.assertEqual(len(FROZEN_INPUTS), 14)
        self.assertEqual(len({pin["path"] for pin in FROZEN_INPUTS}), 14)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (1, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 5, "blocks": 48, "instructions": 217})
        self.assertEqual(len(abi["exports"]), 1)
        export = abi["exports"][0]
        self.assertEqual(export["name"], reference.EXPORT)
        self.assertEqual(export["parameter_codes"], [6, 1, 7])
        self.assertEqual((export["scalar_register_words"], export["result_code"],
                          export["effect_mask"], export["metadata_contract"]), (5, 1, 14, 1))
        self.assertEqual(32 + 320 * len(abi["exports"]), 352)
        self.assertEqual(abi["output"]["bytes"], 8)
        self.assertEqual(abi["output"]["failure_return_u64"],
                         {"invalid": str(reference.EINVAL), "range": str(reference.ERANGE)})
        self.assertTrue(abi["input_is_readonly"] and abi["failure_preserves_entire_output_root"])
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertEqual(abi["source_identity"], {
            "bytes": len(self.raw[abi["source"]]),
            "sha256": hashlib.sha256(self.raw[abi["source"]]).hexdigest(),
            "git_blob": git_blob(self.raw[abi["source"]])})
        original_controls = ast.parse(self.raw["tests/test_linux_kstrtoull_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original_controls)), 14)

    def test_02_all_original_cases_fields_and_order(self):
        self.assertEqual(len(self.original), 6351)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 6351)
        for original, case in zip(self.original, self.cases):
            self.assertEqual({key: case[key] for key in vars(original)}, vars(original))
            self.assertEqual(set(vars(original)), {"name", "captured", "raw_base", "output"})
            self.assertEqual(case["id"], original.name)
            self.assertEqual(case["entry"], original.entry)
            self.assertEqual(case["origin"], "original-kstrtoull-source-corpus")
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
            status, complete = reference.oracle(original.captured, original.raw_base,
                                                original.output)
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
        statuses = Counter()
        for case in self.cases:
            for alignment in adapter.PLANNED_ALIGNMENTS:
                observation = synthetic_observation(case, alignment)
                statuses[check_synthetic(case, observation)] += 1
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 50808)
        self.assertEqual(sum(statuses.values()), 50808)
        self.assertEqual(set(statuses), {0, reference.EINVAL, reference.ERANGE})
        self.assertEqual({item["offset"] for item in OBSERVATIONS}, set(range(8)))
        self.assertTrue(all(item["machine_calls"] == 0 for item in OBSERVATIONS))

    def test_05_fixed_literal_facts_full_words_and_priority(self):
        self.assertEqual(len(source_cases.LITERALS), 36)
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        for name, captured, base, status, value in source_cases.LITERALS:
            case = row(captured, base, label="literal-" + name)
            expected = source_cases.POISON if value is None else value.to_bytes(8, "little")
            self.assertEqual(reference.oracle(captured, base, source_cases.POISON), (status, expected))
            self.assertEqual(adapter.expected(case)[0], status)
            self.assertEqual(bytes(adapter.expected(case)[1][2]), expected)
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 288)
        max_case = row(b"18446744073709551615\0")
        self.assertEqual(adapter.expected(max_case), (0, (max_case["args"][0], 10,
                                                         bytearray(b"\xff" * 8))))
        self.assertEqual(adapter.expected(row(b"18446744073709551616!\0"))[0], reference.ERANGE)
        self.assertEqual(adapter.expected(row(b"18446744073709551615!\0"))[0], reference.EINVAL)

    def test_06_raw_high32_base_aliases_remain_unmasked(self):
        for base in (0, 1, 2, 8, 10, 16, 17, (1 << 32) - 1):
            low = row(b"0\0", base)
            expected_status, expected_roots = adapter.expected(low)
            for high in (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000):
                case = row(b"0\0", high | base)
                status, roots = adapter.expected(case)
                self.assertEqual(status, expected_status)
                self.assertEqual(bytes(roots[2]), bytes(expected_roots[2]))
                self.assertEqual(roots[1], high | base)
                self.assertEqual(case["args"][1], high | base)
                observation = synthetic_observation(case, 7)
                self.assertEqual(observation["raw_base"], high | base)
                self.assertEqual(check_synthetic(case, observation), status)

    def test_07_first_nul_retains_complete_ignored_suffix(self):
        for suffix in (b"", b"\0", b"\xff\n", bytes(range(256)), b"\xff" * 4093):
            captured = b"42\0" + suffix
            case = row(captured)
            status, roots = adapter.expected(case)
            self.assertEqual((status, roots[0], bytes(roots[2])),
                             (0, captured, (42).to_bytes(8, "little")))
            self.assertEqual(check_synthetic(case, synthetic_observation(case, 3)), 0)
        for captured in (b"", b"42", b"\0", b"0" * 4096, b"0" * 4096 + b"\0"):
            case = row(captured)
            status, roots = adapter.expected(case)
            self.assertEqual(status, reference.EINVAL)
            self.assertEqual(roots, case["args"])

    def test_08_shape_refusal_preserves_both_complete_roots(self):
        for length in (0, 1, 7, 9, 15, 16, 4096):
            poison = bytes((37 * index + 19) & 255 for index in range(length))
            for captured in (b"1\0", b"18446744073709551616!\0", b"", b"0" * 4097):
                for base in (10, 17, (1 << 63) | 16):
                    case = row(captured, base, poison)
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
        good = row()
        for replacement in (None, (), {"entry": "other", "output_index": 2, "args": good["args"]},
                            {**good, "output_index": False}, {**good, "output_index": 1}):
            with self.assertRaises(ValueError):
                adapter.expected(replacement)
        invalid = [(False, b"\0" * 8), (-22, b"\0" * 8), (1 << 64, b"\0" * 8),
                   (1, b"\0" * 8), (0, bytearray(8)), (0, b"\0" * 7),
                   (reference.EINVAL, b"\0" * 8), (reference.ERANGE, b"\0" * 8)]
        before = deepcopy(good)
        for answer in invalid:
            with mock.patch.object(reference, "oracle", return_value=answer):
                with self.assertRaises(ValueError):
                    adapter.expected(good)
            self.assertEqual(good, before)
        with mock.patch.object(reference, "oracle", return_value=(0, b"")):
            with self.assertRaises(ValueError):
                adapter.expected(row(output=b""))
        with mock.patch.object(reference, "oracle", side_effect=RuntimeError("model sentinel")):
            with self.assertRaisesRegex(RuntimeError, "model sentinel"):
                adapter.expected(good)
        self.assertEqual(good, before)

    def test_11_discovery_alias_is_exact_and_all_old_fields_survive(self):
        proof = json.loads(self.fixture("discovery-alias-whole-inverse.json"))
        self.assertEqual(len(proof["changed"]), 2)
        parents = {}
        for item in proof["changed"]:
            current = self.raw[item["path"]].decode()
            self.assertEqual(identity(current.encode()), item["candidate_identity"])
            parent = apply_edits(current, item["edits"], reverse=True)
            self.assertEqual(identity(parent.encode()), item["parent_identity"])
            self.assertEqual(apply_edits(parent, item["edits"]), current)
            parents[item["path"]] = parent
        lock_path = "compatibility/native-linux-kstrtoull-v1-linux-source-lock.json"
        old_lock = json.loads(parents[lock_path])
        self.assertNotIn("commit", old_lock)
        new_without_alias = dict(self.lock)
        alias = new_without_alias.pop("commit")
        self.assertEqual(new_without_alias, old_lock)
        self.assertEqual(alias, self.lock["linux"]["commit"])
        self.assertEqual(alias, self.abi["linux_reference"]["commit"])
        self.assertEqual(alias, "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        parent_author = parents["tools/author_linux_kstrtoull_v1.py"]
        self.assertEqual(functions(self.author), functions(parent_author))
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(json.loads(literal(parent_author, "LINUX_LOCK_BYTES")), old_lock)
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-kstrtoull-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_kstrtoull_v1.hepta"])
        self.assertEqual(json_literal(self.author, "PINS"), json_literal(parent_author, "PINS"))

    def test_12_complete_author_data_pins_and_linux_lock_rows(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 20)
        self.assertEqual(len({pin["path"] for pin in pins}), 20)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 18)
        self.assertEqual(len(self.lock["files"]), 18)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(item["commit"], self.lock["commit"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="kstrtoull"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        with tempfile.TemporaryDirectory(prefix="kstrtoull-pin-") as directory:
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
        parent = self.fixture("linux_time64_native.ff014bc0.py.txt")
        self.assertEqual(identity(parent.encode()), proposal["parent_identity"])
        self.assertEqual(len(proposal["edits"]), 4)
        candidate = apply_edits(parent, proposal["edits"])
        self.assertEqual(identity(candidate.encode()), proposal["candidate_identity"])
        self.assertEqual(apply_edits(candidate, proposal["edits"], reverse=True), parent)
        old_components, new_components = literal(parent, "COMPONENTS"), literal(candidate, "COMPONENTS")
        self.assertNotIn("kstrtoull", old_components)
        self.assertEqual(new_components.pop("kstrtoull"), "linux_kstrtoull_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("kstrtoull"),
                         ("linux_kstrtoull_native_cases", "linux_kstrtoull_native_cases"))
        self.assertEqual(new_corpus, old_corpus)
        old_functions, new_functions = functions(parent), functions(candidate)
        self.assertEqual(set(old_functions), set(new_functions))
        for name in old_functions:
            if name not in {"source_paths", "campaign_alignments"}:
                self.assertEqual(new_functions[name], old_functions[name], name)
        self.assertIn('if subject["name"] == "kstrtoull":', new_functions["source_paths"])
        self.assertIn('paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))',
                      new_functions["source_paths"])
        self.assertIn('if subject.get("name") == "kstrtoull":', new_functions["campaign_alignments"])
        self.assertIn("return (0, 1, 2, 3, 4, 5, 6, 7)", new_functions["campaign_alignments"])
        static = self.fixture("linux_time64_native_static.py.txt")
        self.assertEqual(git_blob(static.encode()), proposal["unchanged_static_git"])
        composition = functions(static)["composition"]
        self.assertIn("code in (1, 6, 7)", composition)
        self.assertIn("sum(1 if code == 1 else 2 for code in parameters) <= 6", composition)
        self.assertIn("kind == 2 and result == agreement == 1 and calls == 0", composition)
        self.assertIn("metadata_bytes=32 + 320 * len(records)", composition)
        self.assertEqual(sum(1 if code == 1 else 2 for code in [6, 1, 7]), 5)
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)

    def test_15_synthetic_mutants_reject_full_root_and_type_changes(self):
        case = row(b"42\0ignored\xff", (1 << 63) | 10)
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
        self.assertEqual(len(mutations), 28)
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        for name, changed in mutations:
            with self.subTest(name=name):
                self.assertNotEqual(typed_value(changed), typed_value(baseline))
                with self.assertRaises(AssertionError):
                    check_synthetic(case, changed)
            REFUSAL_OBSERVATIONS.append({"name": name, "kind": "synthetic-record-refusal",
                                         "before": baseline, "mutation": changed,
                                         "machine_calls": 0})
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 28)

    def test_16_adapter_whole_inverse_and_import_boundary(self):
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_jiffies64_to_units_hz_native_cases.py.txt")
        self.assertEqual(len(proof["edits"]), 8)
        self.assertEqual(identity(parent.encode()), proof["parent_identity"])
        self.assertEqual(identity(self.adapter_source.encode()), proof["current_identity"])
        self.assertEqual(apply_edits(parent, proof["edits"]), self.adapter_source)
        self.assertEqual(apply_edits(self.adapter_source, proof["edits"], reverse=True), parent)
        self.assertEqual(functions(parent)["_checked_pin"],
                         functions(self.adapter_source)["_checked_pin"])
        imports = set()
        for node in ast.walk(ast.parse(self.adapter_source)):
            if isinstance(node, ast.Import):
                imports.update(item.name for item in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.add(node.module)
        self.assertEqual(imports, {"__future__", "hashlib", "json", "pathlib", "stat",
                                   "linux_kstrtoull_v1_cases", "linux_kstrtoull_v1_reference"})
        self.assertEqual(adapter.COMPONENT, "kstrtoull")
        self.assertEqual(adapter.EXPORTS, (reference.EXPORT,))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))


if __name__ == "__main__":
    unittest.main()
