#!/usr/bin/env python3
"""Pure data/ABI controls for the canonical-byte kstrtobool ordinary-case adapter.

No HIA interpreter, author, generic native runner, ctypes or process is imported.
Three pinned pure JSON observer functions are extracted by AST into a restricted
namespace for actual JSON type controls; no runner module body is executed.
Synthetic observations contain complete byte roots and relative offsets.
The original sixteen source controls and their qualification are pinned data;
they are not rerun here. The two discovery metadata declarations have explicit
whole-parent inverses and do not inherit a new SOURCE16 execution claim.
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
import linux_kstrtobool_native_cases as adapter
import linux_kstrtobool_v1_cases as source_cases
import linux_kstrtobool_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "tests/fixtures/linux_kstrtobool_native_adapter/"
MASK = (1 << 64) - 1
OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
REFUSAL_OBSERVATIONS = []
PRIVATE_JSON_OBSERVATIONS = []
FROZEN_INPUTS = tuple(json.loads(r'''[
  {
    "path": "src/linux_kstrtobool_v1.hepta",
    "bytes": 4172,
    "sha256": "dede57a061cdf4c350c0653606da81cc36dc40af3957dee323368099e38e4234",
    "git_blob": "27083aabf94fa35b1e6a37c56c4d716c1ad1d7ed",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-kstrtobool-v1-abi.json",
    "bytes": 3438,
    "sha256": "a95bcd60b085389be775dd7ccd2c3980f6dab0d5b5b403d8d5dc5e512c01cf02",
    "git_blob": "71b1cb60933597298859c9ff77b09f90be37a833",
    "mode": 420
  },
  {
    "path": "compatibility/native-linux-kstrtobool-v1-linux-source-lock.json",
    "bytes": 4350,
    "sha256": "5c63005055e009519fb1e4aa49556e000d8aa00cb98793a796589ae35879f731",
    "git_blob": "b4591b750a4bd3e3f5ddc75a6b5a5e19f525ee30",
    "mode": 420
  },
  {
    "path": "tools/author_linux_kstrtobool_v1.py",
    "bytes": 21073,
    "sha256": "1eafcba3ad4bfadb5d68520bf29ab6e249efa8ac727d9cc0cfeb4d460518e714",
    "git_blob": "1d46d67f3553e0db5b3f1a25ef8fb4b6509b5918",
    "mode": 420
  },
  {
    "path": "tests/linux_kstrtobool_v1_reference.py",
    "bytes": 1584,
    "sha256": "da6933d67c34407d4216adcd4d93545b012d08fd56e100f5844477da137d7414",
    "git_blob": "c94384245f7c2f19dfd0e1d2baf9dbae22a9ccc1",
    "mode": 420
  },
  {
    "path": "tests/linux_kstrtobool_v1_cases.py",
    "bytes": 4823,
    "sha256": "2a6a437622f68ffea197a236573a518dbbdddfe80ffcc5184b0ad76570db639f",
    "git_blob": "8ab2ed7dc0024c8871ad1f5a64868151a76c1836",
    "mode": 420
  },
  {
    "path": "tests/linux_kstrtobool_v1_text.py",
    "bytes": 17464,
    "sha256": "33c6797c64b15e664d625333018b708b13d19b5b71b30fdb0f56aeb0717434c5",
    "git_blob": "64b8419728d498a6788b06e7b69e4628c4fecb22",
    "mode": 420
  },
  {
    "path": "tests/test_linux_kstrtobool_v1.py",
    "bytes": 41506,
    "sha256": "3fde4827a65926b47ea93b88c6cfa7763476cb9e89485d64fdb88f752c60c673",
    "git_blob": "5ad99c9c8964147327e9554afe26c2869937a71f",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtobool_native_adapter/linux_kstrtoull_native_cases.py.txt",
    "bytes": 10120,
    "sha256": "d6fe99cc1152e0083abe7f3087411640df6cfca454f583b186f0397a579a9466",
    "git_blob": "260e81750ec351e195ef44fe93aa4e989681fb17",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtobool_native_adapter/test_linux_kstrtoull_native_cases.py.txt",
    "bytes": 35353,
    "sha256": "390bb13bcae329f1caddf98152502770dbd6a6c1bc30be4c320d6579ce70fad0",
    "git_blob": "f6df73f77c0b5dabd8e291a8562d8edcdc39b21e",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtobool_native_adapter/linux_time64_native.7c49adaa.py.txt",
    "bytes": 54378,
    "sha256": "0c830d0b72b39a50966c7eb6f79110f719ea769a16e78b75df79a1ead959deb1",
    "git_blob": "5b3cfed0879095ee570e2cafd629322562af6d92",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtobool_native_adapter/linux_time64_native_static.py.txt",
    "bytes": 31673,
    "sha256": "a06dee6b3b442c1d397d1dbb2897a961c08568b97fc97eb07c450d89127ceb07",
    "git_blob": "8ee2dcae191015a71a8301a4559e853da09a16a6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtobool_native_adapter/author_linux_kstrtobool_v1.source16.py.txt",
    "bytes": 21012,
    "sha256": "bcc6831c4e44a5f6e35dce814915d8dfdcf8ca1ce82bb1c23bd0041db211d1b8",
    "git_blob": "2a41e8c074310d77a8ed7d3dcedc4600ea7ec1a0",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtobool_native_adapter/source16-linux-lock.json",
    "bytes": 4294,
    "sha256": "93a75f836e8e6f193a0741c27f8ea284aa10d60898048147a13114d6cd2117d5",
    "git_blob": "a8e59246a946230ee42ecedb5435c7727c960199",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtobool_native_adapter/source16-report.json",
    "bytes": 23324,
    "sha256": "18da2085a40fe33b34ff796ec6abcb1a52ef5435618e087d902d3b20823a8525",
    "git_blob": "f5355178e5b4fff63c5b5f00087d2bf4a13eee66",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtobool_native_adapter/adapter-whole-inverse.json",
    "bytes": 18445,
    "sha256": "617bfb74b802807a662694e03a230513816c1a590907ab957d3eb60274c97ee3",
    "git_blob": "71f005d32e000e3495455b777a737cfa5a9a5ea6",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtobool_native_adapter/discovery-alias-whole-inverse.json",
    "bytes": 12798,
    "sha256": "615db0748a808986a4100d5f28f8451ae4e98af00fa5d04d7eb4204b5d804f92",
    "git_blob": "d4929f467c51f2b5d7e22366f54044cc0ef56961",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtobool_native_adapter/private-runner-proposal.json",
    "bytes": 6095,
    "sha256": "a2c7e02c8c0449d62fa6f8156c89333fb85ba26a9ea1239b6403197be1110c17",
    "git_blob": "63199c26344f5a7706b52fda1b0b8b89737ab9fc",
    "mode": 420
  },
  {
    "path": "tests/fixtures/linux_kstrtobool_native_adapter/linux_time64_native.kstrtobool.proposed.py.txt",
    "bytes": 55088,
    "sha256": "069f6b85aa205d9850982363cdaf00895a5a37827d5696c65ff27d0ba442e7b3",
    "git_blob": "40ac361c835ffbc1a0072f15c5f184b3f70674a4",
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


def row(captured=b"on", output=b"\xa5", label="independent"):
    return {"id": label, "entry": reference.EXPORT, "output_index": 1,
            "args": adapter.clone_args((captured, output))}


def guard(index, side, length):
    return bytes((101 + index * 19 + side * 73 + offset * 31) & 255
                 for offset in range(length))


def synthetic_observation(case, alignment):
    assert type(alignment) is int and alignment in range(8)
    args = adapter.clone_args(case["args"])
    status, expected = adapter.expected(case)
    roots = []
    for index in (0, 1):
        prefix, suffix = guard(index, 0, 32 + alignment), guard(index, 1, 32)
        before, after = bytes(args[index]), bytes(expected[index])
        roots.append({"index": index, "view_offset": 32 + alignment,
                      "length": len(before),
                      "before_hex": (prefix + before + suffix).hex(),
                      "after_hex": (prefix + after + suffix).hex()})
    return {"kind": "synthetic-adapter-data", "id": case["id"],
            "entry": case["entry"], "offset": alignment,
            "captured_hex": args[0].hex(), "output_index": 1,
            "result": status, "roots": roots, "machine_calls": 0}


def check_synthetic(case, observation):
    """Independent complete-byte check; reject bool-as-int and shortened roots."""
    assert type(observation) is dict
    assert set(observation) == {"kind", "id", "entry", "offset",
                                "captured_hex", "output_index", "result",
                                "roots", "machine_calls"}
    args = adapter.clone_args(case["args"])
    assert observation["kind"] == "synthetic-adapter-data"
    assert type(observation["id"]) is str and observation["id"] == case["id"]
    assert type(observation["entry"]) is str and observation["entry"] == reference.EXPORT
    assert type(observation["offset"]) is int and observation["offset"] in range(8)
    alignment = observation["offset"]
    assert type(observation["captured_hex"]) is str and observation["captured_hex"] == args[0].hex()
    assert type(observation["output_index"]) is int and observation["output_index"] == 1
    assert type(observation["machine_calls"]) is int and observation["machine_calls"] == 0
    status, output = reference.oracle(args[0], bytes(args[1]))
    assert type(observation["result"]) is int and observation["result"] == status
    assert 0 <= observation["result"] <= MASK
    roots = observation["roots"]
    assert type(roots) is list and len(roots) == 2
    for expected_index, root in zip((0, 1), roots):
        assert type(root) is dict and set(root) == {
            "index", "view_offset", "length", "before_hex", "after_hex"}
        assert type(root["index"]) is int and root["index"] == expected_index
        assert type(root["view_offset"]) is int and root["view_offset"] == 32 + alignment
        before = bytes(args[expected_index])
        after = before if expected_index == 0 else output
        assert type(root["length"]) is int and root["length"] == len(before)
        prefix, suffix = guard(expected_index, 0, 32 + alignment), guard(expected_index, 1, 32)
        assert type(root["before_hex"]) is str and root["before_hex"] == (prefix + before + suffix).hex()
        assert type(root["after_hex"]) is str and root["after_hex"] == (prefix + after + suffix).hex()
    return status


def private_json_functions(source):
    """Compile only three complete pinned pure functions, never the runner module."""
    names = ("guard", "encoded_arguments", "validate_observation")
    tree = ast.parse(source)
    selected = []
    for name in names:
        found = [node for node in tree.body
                 if isinstance(node, ast.FunctionDef) and node.name == name]
        assert len(found) == 1
        selected.append(deepcopy(found[0]))
    pure = ast.Module(body=selected, type_ignores=[])
    for node in ast.walk(pure):
        assert not isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal,
                                     ast.AsyncFunctionDef, ast.Await, ast.Yield, ast.YieldFrom))
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id in {"bytes", "range", "isinstance", "enumerate", "encoded_arguments", "type",
                                        "set", "all", "len", "zip", "guard"}
            else:
                assert isinstance(node.func, ast.Attribute)
                assert node.func.attr in {"expected", "hex", "sort", "append"}
    safe = {"bytes": bytes, "range": range, "isinstance": isinstance, "enumerate": enumerate,
            "type": type, "set": set, "all": all, "len": len, "zip": zip, "int": int,
            "list": list, "dict": dict, "str": str, "AssertionError": AssertionError}
    namespace = {"__builtins__": safe, "GUARD": 32}
    exec(compile(ast.fix_missing_locations(pure), __file__, "exec"), namespace)
    assert set(namespace) == {"__builtins__", "GUARD", *names}
    assert namespace["__builtins__"] is safe
    return tuple(namespace[name] for name in names)


class AdapterControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {pin["path"]: read_frozen(pin) for pin in FROZEN_INPUTS}
        cls.original = tuple(source_cases.selected_cases())
        cls.cases = adapter.selected_cases()
        cls.abi = json.loads(cls.raw["compatibility/native-linux-kstrtobool-v1-abi.json"])
        cls.lock = json.loads(cls.raw["compatibility/native-linux-kstrtobool-v1-linux-source-lock.json"])
        cls.author = cls.raw["tools/author_linux_kstrtobool_v1.py"].decode()
        cls.adapter_source = Path(adapter.__file__).read_text()

    def fixture(self, name):
        return self.raw[FIXTURES + name].decode()

    def test_01_whole_sources_and_exact_abi(self):
        self.assertEqual(len(FROZEN_INPUTS), 19)
        self.assertEqual(len({pin["path"] for pin in FROZEN_INPUTS}), 19)
        for pin in FROZEN_INPUTS:
            self.assertEqual(read_frozen(pin), self.raw[pin["path"]])
        abi = self.abi
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (1, 0, []))
        self.assertEqual(abi["source_counts"], {"functions": 1, "blocks": 18, "instructions": 65})
        self.assertEqual(len(abi["exports"]), 1)
        export = abi["exports"][0]
        self.assertEqual(export["name"], reference.EXPORT)
        self.assertEqual(export["parameter_codes"], [6, 7])
        self.assertEqual((export["scalar_register_words"], export["result_code"],
                          export["effect_mask"], export["metadata_contract"]), (4, 1, 14, 1))
        self.assertEqual(abi["expected_metadata_bytes"], 352)
        self.assertEqual(32 + 320 * len(abi["exports"]), 352)
        self.assertEqual(abi["output"]["bytes"], 1)
        self.assertEqual(abi["output"]["layout"],
                         [{"bytes": 1, "name": "canonical_boolean", "offset": 0, "values": [0, 1]}])
        self.assertEqual(abi["output"]["failure_return_u64"], {"invalid": str(reference.EINVAL)})
        self.assertTrue(abi["input_is_readonly"] and abi["failure_preserves_entire_output_root"])
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"], "HOLD")
        self.assertEqual(abi["source_identity"], {
            "bytes": len(self.raw[abi["source"]]),
            "sha256": hashlib.sha256(self.raw[abi["source"]]).hexdigest(),
            "git_blob": git_blob(self.raw[abi["source"]])})
        original_controls = ast.parse(self.raw["tests/test_linux_kstrtobool_v1.py"])
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(original_controls)), 16)

    def test_02_all_original_cases_fields_and_order(self):
        self.assertEqual(len(self.original), 66052)
        self.assertEqual(len(self.cases), len(self.original))
        self.assertEqual(len({case["id"] for case in self.cases}), 66052)
        families = Counter()
        for original, case in zip(self.original, self.cases):
            self.assertIs(type(original), dict)
            self.assertEqual(set(original), {"label", "entry", "captured", "output", "family"})
            self.assertEqual({key: case[key] for key in original}, original)
            self.assertEqual(set(case), set(original) | {"id", "output_index", "origin", "args"})
            self.assertEqual(case["id"], original["label"])
            self.assertEqual(case["entry"], original["entry"])
            self.assertEqual(case["origin"], "original-kstrtobool-source-corpus")
            self.assertIs(type(case["output_index"]), int)
            self.assertEqual(case["output_index"], 1)
            self.assertEqual(case["args"], (original["captured"], bytearray(original["output"])))
            self.assertIs(type(case["args"][0]), bytes)
            self.assertIs(type(case["args"][1]), bytearray)
            families[original["family"]] += 1
        self.assertEqual(families, {"empty": 1, "single": 256, "pair": 65536,
                                    "literal": 55, "suffix": 168, "shape": 36})
        self.assertTrue(any(len(case["args"][0]) == 0 for case in self.cases))
        self.assertTrue(any(len(case["args"][0]) == 4099 for case in self.cases))
        self.assertTrue(any(len(case["args"][1]) == 4096 for case in self.cases))
        good = dict(self.original[0])
        malformed = [None, (), {**good, "extra": 0}, {key: value for key, value in good.items()
                     if key != "family"}, {**good, "entry": "other"},
                     {**good, "entry": False}, {**good, "label": 0},
                     {**good, "family": False}, {**good, "captured": bytearray()},
                     {**good, "output": bytearray(b"\xa5")}]
        for original in malformed:
            before = deepcopy(original)
            with mock.patch.object(source_cases, "selected_cases", return_value=[original]):
                with self.assertRaises(ValueError):
                    adapter.selected_cases()
            self.assertEqual(original, before)

    def test_03_expected_uses_independent_model_and_keeps_source_rows(self):
        statuses, values = Counter(), Counter()
        for original, case in zip(self.original, self.cases):
            before = deepcopy(case)
            status, complete = reference.oracle(original["captured"], original["output"])
            got, roots = adapter.expected(case)
            self.assertIs(type(got), int)
            self.assertEqual(got, status)
            self.assertEqual(roots, (original["captured"], bytearray(complete)))
            self.assertIsNot(roots[1], case["args"][1])
            self.assertEqual(case, before)
            statuses[status] += 1
            if status:
                self.assertEqual(bytes(roots[1]), original["output"])
            else:
                self.assertIn(bytes(roots[1]), (b"\x00", b"\x01"))
                values[bytes(roots[1])] += 1
        self.assertEqual(statuses, {0: 3778, reference.EINVAL: 62274})
        self.assertEqual(values, {b"\x00": 1889, b"\x01": 1889})

    def test_04_full_eight_offset_synthetic_matrix(self):
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        self.assertEqual(OBSERVATIONS, [])
        statuses = Counter()
        compared = 0
        for case in self.cases:
            for alignment in adapter.PLANNED_ALIGNMENTS:
                observation = synthetic_observation(case, alignment)
                statuses[check_synthetic(case, observation)] += 1
                compared += sum(len(bytes.fromhex(root["before_hex"]))
                                for root in observation["roots"])
                OBSERVATIONS.append(observation)
        self.assertEqual(len(OBSERVATIONS), 528416)
        self.assertEqual(sum(statuses.values()), 528416)
        self.assertEqual(statuses, {0: 30224, reference.EINVAL: 498192})
        expected_bytes = sum(1080 + 8 * (len(case["args"][0]) + len(case["args"][1]))
                             for case in self.cases)
        self.assertEqual(compared, expected_bytes)
        self.assertEqual({item["offset"] for item in OBSERVATIONS}, set(range(8)))
        self.assertTrue(all(item["machine_calls"] == 0 for item in OBSERVATIONS))

    def test_05_fixed_literal_facts_and_canonical_payload(self):
        self.assertEqual(len(source_cases.LITERALS), 55)
        self.assertEqual(GOLDEN_OBSERVATIONS, [])
        for name, captured, status, value in source_cases.LITERALS:
            case = row(captured, label="literal-" + name)
            expected = b"\xa5" if value is None else bytes((value,))
            self.assertEqual(reference.oracle(captured, b"\xa5"), (status, expected))
            self.assertEqual(adapter.expected(case)[0], status)
            self.assertEqual(bytes(adapter.expected(case)[1][1]), expected)
            for alignment in range(8):
                observation = synthetic_observation(case, alignment)
                self.assertEqual(check_synthetic(case, observation), status)
                GOLDEN_OBSERVATIONS.append(observation)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 440)
        for captured, payload in ((b"on", b"\x01"), (b"of", b"\x00"),
                                  (b"enabled!", b"\x01"), (b"disabled!", b"\x00")):
            status, args = adapter.expected(row(captured))
            self.assertIs(type(status), int)
            self.assertEqual((status, bytes(args[1])), (0, payload))
        for captured in (b"\x10", b"\x11", b"o", b"O", b"o\0n"):
            self.assertEqual(adapter.expected(row(captured))[0], reference.EINVAL)

    def test_06_exact_first_and_second_byte_tables(self):
        true_first, false_first = set(b"eEyYtT1"), set(b"dDnNfF0")
        for first in range(256):
            value = 1 if first in true_first else 0 if first in false_first else None
            status, roots = adapter.expected(row(bytes((first,))))
            expected = (reference.EINVAL, b"\xa5") if value is None else (0, bytes((value,)))
            self.assertEqual((status, bytes(roots[1])), expected, first)
            for second in (0, 10, ord("n"), ord("N"), ord("f"), ord("F"), 255):
                value = (1 if first in true_first else 0 if first in false_first else
                         1 if first in b"oO" and second in b"nN" else
                         0 if first in b"oO" and second in b"fF" else None)
                status, roots = adapter.expected(row(bytes((first, second))))
                expected = (reference.EINVAL, b"\xa5") if value is None else (0, bytes((value,)))
                self.assertEqual((status, bytes(roots[1])), expected, (first, second))
        for first in b"oO":
            for second in range(256):
                value = 1 if second in b"nN" else 0 if second in b"fF" else None
                status, roots = adapter.expected(row(bytes((first, second))))
                expected = (reference.EINVAL, b"\xa5") if value is None else (0, bytes((value,)))
                self.assertEqual((status, bytes(roots[1])), expected, (first, second))
        self.assertEqual(len(true_first), 7)
        self.assertEqual(len(false_first), 7)
        self.assertTrue(true_first.isdisjoint(false_first))

    def test_07_prefix_selection_retains_complete_ignored_suffix(self):
        for prefix, payload in ((b"e", b"\x01"), (b"0", b"\x00"),
                                (b"ON", b"\x01"), (b"Of", b"\x00")):
            for suffix in (b"", b"\0", b"\xff\n", bytes(range(256)), b"\xff" * 4097):
                captured = prefix + suffix
                case = row(captured)
                status, roots = adapter.expected(case)
                self.assertEqual((status, roots[0], bytes(roots[1])), (0, captured, payload))
                self.assertEqual(case["args"][0], captured)
                self.assertEqual(check_synthetic(case, synthetic_observation(case, 3)), 0)
        for prefix in (b"ox", b"o\0", b"\0x", b"\x10x", b"\x11x", b"\xffx"):
            for suffix in (b"", b"n", b"f", bytes(range(256)), b"\xff" * 4097):
                case = row(prefix + suffix)
                status, roots = adapter.expected(case)
                self.assertEqual(status, reference.EINVAL)
                self.assertEqual(roots, case["args"])
        for captured in (b"", b"o", b"O", b"\0"):
            case = row(captured)
            self.assertEqual(adapter.expected(case), (reference.EINVAL, case["args"]))

    def test_08_shape_refusal_preserves_both_complete_roots(self):
        for length in (0, 2, 7, 8, 16, 4096):
            poison = bytes((37 * index + 19) & 255 for index in range(length))
            for captured in (b"e", b"d", b"on", b"o", b"", b"of" + b"\xff" * 4097):
                case = row(captured, poison)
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
        shared = bytearray(b"on\0ignored")
        args = (memoryview(shared), memoryview(shared))
        cloned = adapter.clone_args(args)
        before = bytes(shared)
        self.assertEqual(cloned, (before, bytearray(before)))
        shared[:] = b"x" * len(shared)
        self.assertEqual(cloned[0], before)
        self.assertEqual(bytes(cloned[1]), before)
        cloned[1][0] ^= 1
        self.assertEqual(cloned[0], before)
        class BytesSubclass(bytes):
            pass
        invalid_views = ("bytes", [1, 2], 3, None, False, True, BytesSubclass(b"x"),
                         memoryview(b"12345678")[::2],
                         memoryview(b"12345678").cast("B", shape=[2, 4]),
                         memoryview(b"12345678").cast("b"))
        for bad in invalid_views:
            for index in (0, 1):
                args = [b"on", b"\xa5"]
                args[index] = bad
                with self.subTest(index=index, kind=type(bad).__name__), self.assertRaises(ValueError):
                    adapter.clone_args(args)
        for args in (None, (), (b"",), (b"", b"", 0), {0: b"", 1: b""}):
            with self.assertRaises(ValueError):
                adapter.clone_args(args)
        self.assertEqual(adapter.clone_args((b"", b"")), (b"", bytearray()))
        self.assertEqual(adapter.clone_args([bytearray(b"e"), memoryview(b"\xa5")]),
                         (b"e", bytearray(b"\xa5")))

    def test_10_oracle_contract_refusals_are_not_normalized(self):
        good = row()
        class EntrySubclass(str):
            pass
        for replacement in (None, (), {"entry": "other", "output_index": 1, "args": good["args"]},
                            {**good, "entry": EntrySubclass(reference.EXPORT)},
                            {**good, "output_index": False}, {**good, "output_index": True},
                            {**good, "output_index": 0}, {**good, "output_index": 2}):
            with self.assertRaises(ValueError):
                adapter.expected(replacement)
        invalid = [(False, b"\x00"), (True, b"\x01"), (-22, b"\x00"),
                   (1 << 64, b"\x00"), (1, b"\x00"), ((-34) & MASK, b"\xa5"),
                   (0, bytearray(b"\x00")), (0, b""), (0, b"\x00\x00"),
                   (0, b"\x02"), (0, b"\xff"), (reference.EINVAL, b"\x00")]
        before = deepcopy(good)
        for answer in invalid:
            with mock.patch.object(reference, "oracle", return_value=answer):
                with self.assertRaises(ValueError):
                    adapter.expected(good)
            self.assertEqual(good, before)
        for output in (b"", b"\x00\x00"):
            with mock.patch.object(reference, "oracle", return_value=(0, output)):
                with self.assertRaises(ValueError):
                    adapter.expected(row(output=output))
        with mock.patch.object(reference, "oracle", side_effect=RuntimeError("model sentinel")):
            with self.assertRaisesRegex(RuntimeError, "model sentinel"):
                adapter.expected(good)
        for payload in (b"\x00", b"\x01"):
            with mock.patch.object(reference, "oracle", return_value=(0, payload)):
                status, args = adapter.expected(good)
                self.assertIs(type(status), int)
                self.assertEqual((status, bytes(args[1])), (0, payload))
                self.assertIsNot(args[1], good["args"][1])
        self.assertEqual(good, before)

    def test_11_discovery_alias_exact_source16_lineage_and_seventeen_unchanged(self):
        proof = json.loads(self.fixture("discovery-alias-whole-inverse.json"))
        self.assertEqual(len(proof["changed"]), 2)
        self.assertEqual((proof["original_source_inputs"], proof["unchanged_original_inputs"],
                          proof["metadata_declarations_changed"]), (19, 17, 2))
        parents = {}
        for item in proof["changed"]:
            current = self.raw[item["path"]].decode()
            self.assertEqual(identity(current.encode()), item["candidate_identity"])
            parent = apply_edits(current, item["edits"], reverse=True)
            self.assertEqual(identity(parent.encode()), item["parent_identity"])
            self.assertEqual(apply_edits(parent, item["edits"]), current)
            parents[item["path"]] = parent
        lock_path = "compatibility/native-linux-kstrtobool-v1-linux-source-lock.json"
        author_path = "tools/author_linux_kstrtobool_v1.py"
        old_lock = json.loads(parents[lock_path])
        self.assertEqual(parents[lock_path], self.fixture("source16-linux-lock.json"))
        self.assertEqual(parents[author_path], self.fixture("author_linux_kstrtobool_v1.source16.py.txt"))
        self.assertNotIn("commit", old_lock)
        new_without_alias = dict(self.lock)
        alias = new_without_alias.pop("commit")
        self.assertEqual(new_without_alias, old_lock)
        self.assertEqual(alias, self.lock["linux"]["commit"])
        self.assertEqual(alias, self.abi["linux_reference"]["commit"])
        self.assertEqual(alias, "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        self.assertEqual({item["commit"] for item in old_lock["files"]}, {alias})
        self.assertEqual(self.abi["linux_reference"]["lock"], lock_path)
        parent_author = parents[author_path]
        self.assertEqual(functions(self.author), functions(parent_author))
        self.assertEqual(literal(self.author, "LINUX_LOCK_BYTES").encode(), self.raw[lock_path])
        self.assertEqual(json.loads(literal(parent_author, "LINUX_LOCK_BYTES")), old_lock)
        self.assertEqual(literal(self.author, "ABI_BYTES").encode(),
                         self.raw["compatibility/native-linux-kstrtobool-v1-abi.json"])
        self.assertEqual(literal(self.author, "PUBLIC_SOURCE").encode(),
                         self.raw["src/linux_kstrtobool_v1.hepta"])
        self.assertEqual(json_literal(self.author, "PINS"), json_literal(parent_author, "PINS"))
        qualification = json.loads(self.fixture("source16-report.json"))
        self.assertEqual((qualification["status"], qualification["tests"],
                          qualification["errors"], qualification["failures"]), ("PASS", 16, 0, 0))
        self.assertEqual(qualification["source_input_count"], 19)
        self.assertEqual(qualification["loaded_project_module_count"], 5)
        self.assertEqual(qualification["source_inputs_before"], qualification["source_inputs_after"])
        self.assertEqual(qualification["vm_calls_minus_returns"], 4)
        self.assertEqual(qualification["vm_counters"]["calls"], 73152)
        self.assertEqual(qualification["vm_counters"]["returns"], 73148)
        self.assertEqual(qualification["raw_observations"]["CORPUS_OBSERVATIONS"]["rows"], 66052)
        for name in ("compiler", "decoder", "gate", "subject_loads", "subject_calls", "guest"):
            self.assertEqual(qualification["execution"][name], 0)
        unchanged = []
        for path, pin in qualification["source_inputs_before"].items():
            if path in parents:
                self.assertEqual(identity(parents[path].encode()),
                                 {"bytes": pin["bytes"], "sha256": pin["sha256"],
                                  "git_blob_sha": pin["git_blob"]})
            else:
                self.assertEqual(read_frozen({"path": path, **pin}),
                                 (ROOT / path).read_bytes())
                unchanged.append(path)
        self.assertEqual(len(unchanged), 17)
        self.assertTrue(proof["source16_not_reexecuted"])
        self.assertTrue(proof["hia_abi_reference_cases_vm_original16_methods_unchanged"])

    def test_12_complete_author_data_pins_and_linux_lock_rows(self):
        pins = tuple(json_literal(self.author, "PINS"))
        self.assertEqual(adapter.AUTHOR_DATA_PINS, pins)
        self.assertEqual(len(pins), 10)
        self.assertEqual(len({pin["path"] for pin in pins}), 10)
        linux = {pin["path"]: pin for pin in pins if pin["path"].startswith("tests/linux_reference/")}
        self.assertEqual(len(linux), 8)
        self.assertEqual(len(self.lock["files"]), 8)
        self.assertEqual({item["local_path"] for item in self.lock["files"]}, set(linux))
        for item in self.lock["files"]:
            self.assertEqual(item["commit"], self.lock["commit"])
            for field in ("bytes", "sha256", "git_blob", "mode"):
                self.assertEqual(item[field], linux[item["local_path"]][field])
        before = {pin["path"]: read_frozen(pin) for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="kstrtobool"),
                         {ROOT / pin["path"] for pin in pins})
        self.assertEqual({pin["path"]: read_frozen(pin) for pin in pins}, before)

    def test_13_path_identity_refusals_and_other_component_empty_branch(self):
        class UnreadableRoot:
            def __fspath__(self):
                raise AssertionError("other component converted a root")
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component="values"), set())
        self.assertEqual(adapter.author_data_paths(UnreadableRoot(), component=None), set())
        with tempfile.TemporaryDirectory(prefix="kstrtobool-pin-") as directory:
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
        parent = self.fixture("linux_time64_native.7c49adaa.py.txt")
        self.assertEqual(identity(parent.encode()), proposal["parent_identity"])
        self.assertEqual(len(proposal["edits"]), 5)
        candidate = apply_edits(parent, proposal["edits"])
        self.assertEqual(candidate, self.fixture("linux_time64_native.kstrtobool.proposed.py.txt"))
        self.assertEqual(identity(candidate.encode()), proposal["candidate_identity"])
        self.assertEqual(apply_edits(candidate, proposal["edits"], reverse=True), parent)
        old_components, new_components = literal(parent, "COMPONENTS"), literal(candidate, "COMPONENTS")
        self.assertEqual((len(old_components), len(new_components)), (23, 24))
        self.assertNotIn("kstrtobool", old_components)
        self.assertEqual(new_components.pop("kstrtobool"), "linux_kstrtobool_v1")
        self.assertEqual(new_components, old_components)
        old_corpus, new_corpus = literal(parent, "CORPUS_MODULES"), literal(candidate, "CORPUS_MODULES")
        self.assertEqual(new_corpus.pop("kstrtobool"),
                         ("linux_kstrtobool_native_cases", "linux_kstrtobool_native_cases"))
        self.assertEqual(new_corpus, old_corpus)
        old_functions, new_functions = functions(parent), functions(candidate)
        self.assertEqual(set(old_functions), set(new_functions))
        unchanged = []
        for name in old_functions:
            if name not in {"source_paths", "campaign_alignments", "validate_observation"}:
                self.assertEqual(new_functions[name], old_functions[name], name)
                unchanged.append(name)
        self.assertEqual(unchanged, proposal["unchanged_function_names"])
        self.assertEqual(len(unchanged), 35)
        self.assertEqual((proposal["original_registration_edits"],
                          proposal["strict_json_observer_edits"]), (4, 1))
        self.assertEqual(len(proposal["r1_to_r2_edits"]), 1)
        unexecuted_r1 = apply_edits(candidate, proposal["r1_to_r2_edits"], reverse=True)
        self.assertEqual(git_blob(unexecuted_r1.encode()),
                         proposal["original_r1_unexecuted_private"]["git_blob"])
        self.assertEqual(apply_edits(parent, proposal["edits"][:4]), unexecuted_r1)
        self.assertEqual(functions(unexecuted_r1)["validate_observation"],
                         old_functions["validate_observation"])
        strict = new_functions["validate_observation"]
        self.assertIn("assert type(roots) is list", strict)
        self.assertIn('assert all(type(row["index"]) is int for row in roots)', strict)
        self.assertIn("assert all(type(row) is dict for row in roots)", strict)
        self.assertIn('type(row["before_hex"]) is str and type(row["after_hex"]) is str', strict)
        parent_classes = {node.name: ast.get_source_segment(parent, node)
                          for node in ast.parse(parent).body if isinstance(node, ast.ClassDef)}
        candidate_classes = {node.name: ast.get_source_segment(candidate, node)
                             for node in ast.parse(candidate).body if isinstance(node, ast.ClassDef)}
        self.assertEqual(set(parent_classes), {"GuardedRoot"})
        self.assertEqual(candidate_classes, parent_classes)
        self.assertIn('if subject["name"] == "kstrtobool":', new_functions["source_paths"])
        self.assertIn('paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))',
                      new_functions["source_paths"])
        self.assertIn('if subject.get("name") == "kstrtobool":', new_functions["campaign_alignments"])
        self.assertIn("return (0, 1, 2, 3, 4, 5, 6, 7)", new_functions["campaign_alignments"])
        static = self.fixture("linux_time64_native_static.py.txt")
        self.assertEqual(git_blob(static.encode()), proposal["unchanged_static_git"])
        composition = functions(static)["composition"]
        self.assertIn("code in (1, 6, 7)", composition)
        self.assertIn("sum(1 if code == 1 else 2 for code in parameters) <= 6", composition)
        self.assertIn("kind == 2 and result == agreement == 1 and calls == 0", composition)
        self.assertIn("metadata_bytes=32 + 320 * len(records)", composition)
        self.assertEqual(sum(1 if code == 1 else 2 for code in [6, 7]), 4)
        self.assertFalse(proposal["shared_files_modified"] or proposal["main_modified"])
        self.assertEqual(proposal["new_processes"], 0)
        self.assertEqual(proposal["subject_loads"], 0)
        self.assertEqual(proposal["subject_calls"], 0)

    def test_15_synthetic_mutants_reject_full_root_and_type_changes(self):
        case = row(b"on\0ignored\xff")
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
                  ("offset", True), ("captured_hex", b"on".hex()), ("captured_hex", False),
                  ("output_index", 0), ("output_index", True), ("result", 1 << 32),
                  ("result", False), ("result", -22), ("machine_calls", 1),
                  ("machine_calls", False), ("kind", "unknown"))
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
        containers = (("empty-dict-roots", {}), ("empty-text-roots", ""),
                      ("tuple-roots", tuple(deepcopy(baseline["roots"]))),
                      ("mapped-roots", {str(index): deepcopy(root)
                                         for index, root in enumerate(baseline["roots"])}))
        for name, roots in containers:
            changed = deepcopy(baseline)
            changed["roots"] = roots
            mutations.append((name, changed))
        self.assertEqual(len(mutations), 32)
        self.assertEqual(REFUSAL_OBSERVATIONS, [])
        for name, changed in mutations:
            with self.subTest(name=name):
                self.assertNotEqual(typed_value(changed), typed_value(baseline))
                with self.assertRaises(AssertionError):
                    check_synthetic(case, changed)
            REFUSAL_OBSERVATIONS.append({"name": name, "kind": "synthetic-record-refusal",
                                         "before": baseline, "mutation": changed,
                                         "roots_container_type": type(changed["roots"]).__name__,
                                         "machine_calls": 0})
        self.assertEqual(len(REFUSAL_OBSERVATIONS), 32)

    def test_16_adapter_whole_inverse_and_import_boundary(self):
        proof = json.loads(self.fixture("adapter-whole-inverse.json"))
        parent = self.fixture("linux_kstrtoull_native_cases.py.txt")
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
                                   "linux_kstrtobool_v1_cases", "linux_kstrtobool_v1_reference"})
        self.assertEqual(adapter.COMPONENT, "kstrtobool")
        self.assertEqual(adapter.EXPORTS, (reference.EXPORT,))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        parent_controls = self.fixture("test_linux_kstrtoull_native_cases.py.txt")
        current_controls = Path(__file__).read_text()
        parent_functions, current_functions = functions(parent_controls), functions(current_controls)
        unchanged = ("git_blob", "identity", "read_frozen", "assignment", "literal", "json_literal",
                     "functions", "apply_edits", "typed_value", "guard")
        for name in unchanged:
            self.assertEqual(current_functions[name], parent_functions[name], name)
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in ast.walk(ast.parse(parent_controls))), 16)


    def test_17_actual_private_validator_strict_json_roots_and_indices(self):
        proposal = json.loads(self.fixture("private-runner-proposal.json"))
        parent_source = self.fixture("linux_time64_native.7c49adaa.py.txt")
        private_source = self.fixture("linux_time64_native.kstrtobool.proposed.py.txt")
        self.assertEqual(identity(private_source.encode()), proposal["candidate_identity"])
        parent_guard, parent_encode, parent_validate = private_json_functions(parent_source)
        actual_guard, actual_encode, actual_validate = private_json_functions(private_source)
        class Cases:
            expected = staticmethod(adapter.expected)
        subject = {"cases": Cases}
        samples = ((b"Y", b"\xa5"), (b"N", b"\xa5"), (b"on\0\xff", b"\xa5"),
                   (b"?", b"\xa5"), (b"o", b"\xa5"), (b"", b"\xa5"),
                   (b"Y", b""), (b"N", b"\xa5\xa5"))
        self.assertEqual(PRIVATE_JSON_OBSERVATIONS, [])
        baseline_count = refusal_count = old_bool_acceptance = 0
        for sample_index, (captured, output) in enumerate(samples):
            case = row(captured, output)
            case["id"] = f"private-json-{sample_index}"
            for alignment in range(8):
                status, expected_args = adapter.expected(case)
                observation = {"id": case["id"], "entry": case["entry"],
                               "alignment": alignment, "result": status,
                               "arguments": actual_encode(case["args"]), "roots": []}
                expected_total = 0
                for index in (0, 1):
                    initial, expected = bytes(case["args"][index]), bytes(expected_args[index])
                    allocation = 0x10000 * (index + 1)
                    prefix = actual_guard(index, 0, 32 + alignment)
                    suffix = actual_guard(index, 1, 32)
                    self.assertEqual(prefix, parent_guard(index, 0, 32 + alignment))
                    self.assertEqual(suffix, parent_guard(index, 1, 32))
                    observation["roots"].append({
                        "index": index, "allocation_address": allocation,
                        "address": allocation + len(prefix),
                        "before_hex": (prefix + initial + suffix).hex(),
                        "after_hex": (prefix + expected + suffix).hex()})
                    expected_total += len(prefix) + len(expected) + len(suffix)
                self.assertEqual(observation["arguments"], parent_encode(case["args"]))
                raw_json = json.dumps(observation, sort_keys=True, separators=(",", ":"))
                parsed = json.loads(raw_json)
                self.assertEqual(actual_validate(case, alignment, parsed, subject), expected_total)
                self.assertEqual(parent_validate(case, alignment, parsed, subject), expected_total)
                self.assertEqual(json.dumps(parsed, sort_keys=True, separators=(",", ":")), raw_json)
                PRIVATE_JSON_OBSERVATIONS.append({
                    "kind": "private-json-baseline", "id": case["id"], "alignment": alignment,
                    "raw_json": raw_json, "complete_root_bytes": expected_total,
                    "private_source": proposal["candidate_identity"],
                    "parent_accepts": True, "current_accepts": True, "machine_calls": 0})
                baseline_count += 1
                replacements = (
                    ("empty-dict-roots", ("roots",), {}),
                    ("empty-text-roots", ("roots",), ""),
                    ("null-roots", ("roots",), None),
                    ("bool-roots", ("roots",), False),
                    ("indexed-dict-roots", ("roots",),
                     {"0": parsed["roots"][0], "1": parsed["roots"][1]}),
                    ("list-first-root", ("roots", 0), list(parsed["roots"][0].values())),
                    ("null-first-root", ("roots", 0), None),
                    ("false-index-zero", ("roots", 0, "index"), False),
                    ("float-index-zero", ("roots", 0, "index"), 0.0),
                    ("true-index-one", ("roots", 1, "index"), True),
                    ("float-index-one", ("roots", 1, "index"), 1.0),
                    ("integer-before-hex", ("roots", 0, "before_hex"), 0),
                    ("null-after-hex", ("roots", 0, "after_hex"), None),
                    ("list-second-before-hex", ("roots", 1, "before_hex"), []),
                    ("bool-second-after-hex", ("roots", 1, "after_hex"), False),
                    ("extra-first-root-field", ("roots", 0, "extra"), 0),
                    ("text-root-index", ("roots", 1, "index"), "1"),
                    ("wrong-before-hex", ("roots", 0, "before_hex"), "00"),
                    ("wrong-after-hex", ("roots", 1, "after_hex"), "00"),
                    ("bool-allocation", ("roots", 0, "allocation_address"), True),
                    ("float-allocation", ("roots", 0, "allocation_address"), 65536.0),
                    ("bool-address", ("roots", 1, "address"), True),
                    ("float-address", ("roots", 1, "address"),
                     float(parsed["roots"][1]["address"])),
                )
                mutations = []
                for label, path, value in replacements:
                    changed = deepcopy(parsed)
                    target = changed
                    for key in path[:-1]:
                        target = target[key]
                    target[path[-1]] = value
                    mutations.append((label, changed))
                changed = deepcopy(parsed)
                changed["roots"][0].pop("index")
                mutations.append(("missing-first-root-index", changed))
                self.assertEqual(len(mutations), 24)
                for label, changed in mutations:
                    changed_json = json.dumps(changed, sort_keys=True, separators=(",", ":"))
                    roundtrip = json.loads(changed_json)
                    self.assertNotEqual(changed_json, raw_json)
                    parent_accepts = None
                    if label in ("false-index-zero", "true-index-one"):
                        self.assertEqual(parent_validate(case, alignment, roundtrip, subject),
                                         expected_total)
                        parent_accepts = True
                        old_bool_acceptance += 1
                    with self.subTest(sample=sample_index, alignment=alignment, mutation=label):
                        with self.assertRaises(AssertionError):
                            actual_validate(case, alignment, roundtrip, subject)
                    self.assertEqual(json.dumps(roundtrip, sort_keys=True,
                                                separators=(",", ":")), changed_json)
                    PRIVATE_JSON_OBSERVATIONS.append({
                        "kind": "private-json-refusal", "id": case["id"], "alignment": alignment,
                        "mutation": label, "baseline_json": raw_json, "raw_json": changed_json,
                        "parent_accepts": parent_accepts, "current_accepts": False,
                        "private_source": proposal["candidate_identity"], "machine_calls": 0})
                    refusal_count += 1
        class EmptyCases:
            @staticmethod
            def expected(case):
                return 0, ()
        scalar_case = {"id": "existing-scalar-empty-roots", "entry": "synthetic_scalar",
                       "args": ()}
        scalar = {"id": scalar_case["id"], "entry": scalar_case["entry"], "alignment": 0,
                  "result": 0, "arguments": [], "roots": []}
        scalar_subject = {"cases": EmptyCases}
        scalar_json = json.dumps(scalar, sort_keys=True, separators=(",", ":"))
        self.assertEqual(parent_validate(scalar_case, 0, json.loads(scalar_json), scalar_subject), 0)
        self.assertEqual(actual_validate(scalar_case, 0, json.loads(scalar_json), scalar_subject), 0)
        PRIVATE_JSON_OBSERVATIONS.append({
            "kind": "existing-scalar-json-baseline", "raw_json": scalar_json,
            "parent_accepts": True, "current_accepts": True, "machine_calls": 0})
        for label, value in (("empty-dict-roots", {}), ("empty-text-roots", "")):
            changed = {**scalar, "roots": value}
            raw_json = json.dumps(changed, sort_keys=True, separators=(",", ":"))
            parsed = json.loads(raw_json)
            self.assertEqual(parent_validate(scalar_case, 0, parsed, scalar_subject), 0)
            with self.assertRaises(AssertionError):
                actual_validate(scalar_case, 0, parsed, scalar_subject)
            PRIVATE_JSON_OBSERVATIONS.append({
                "kind": "existing-scalar-json-refusal", "mutation": label, "raw_json": raw_json,
                "parent_accepts": True, "current_accepts": False, "machine_calls": 0})
        self.assertEqual((baseline_count, refusal_count, old_bool_acceptance), (64, 1536, 128))
        self.assertEqual(len(PRIVATE_JSON_OBSERVATIONS), 1603)


if __name__ == "__main__":
    unittest.main()
