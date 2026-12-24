#!/usr/bin/env python3
"""Pure adapter/model controls; no native observer, compiler or loader import."""
import ast
import hashlib
import json
from pathlib import Path
import unittest

import author_linux_ktime_order_v1 as author
import linux_ktime_order_native_cases as adapter
import linux_ktime_order_v1_cases as original
import linux_ktime_order_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = "tests/linux_ktime_order_native_cases.py"
TEST = "tests/test_linux_ktime_order_native_cases.py"
DOC = "docs/native-linux-ktime-order-v1-adapter.md"
EVIDENCE = {}


class KtimeOrderAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.originals = original.selected_cases()
        cls.rows = list(adapter.selected_cases())

    def reject_originals(self, rows):
        saved = original.selected_cases
        try:
            original.selected_cases = lambda: rows
            with self.assertRaises(ValueError):
                list(adapter.selected_cases())
        finally:
            original.selected_cases = saved

    def test_complete_original_corpus_kept_in_order(self):
        self.assertEqual(adapter.EXPORTS, reference.ENTRIES)
        self.assertEqual(len(self.rows), 8475)
        self.assertEqual(len({row["id"] for row in self.rows}), 8475)
        self.assertEqual(len({(row["entry"], row["args"]) for row in self.rows}), 8475)
        self.assertEqual([row["id"] for row in self.rows],
                         [row["id"] for row in self.originals])
        for row, old in zip(self.rows, self.originals, strict=True):
            self.assertEqual(set(row), {"id", "entry", "args", "output_index"})
            self.assertEqual(type(row["args"]), tuple)
            self.assertEqual((row["entry"], row["args"]),
                             (old["entry"], old["arguments"]))
            self.assertIsNone(row["output_index"])
            actual, unchanged = adapter.expected(row)
            self.assertEqual(type(actual), int)
            self.assertEqual(unchanged, row["args"])
            self.assertEqual(actual, reference.expected(row["entry"], row["args"]))
            self.assertEqual(actual, old["expected_return"])
        EVIDENCE["unchanged_case_order_and_vectors"] = len(self.rows)

    def test_literal_results_and_full_width_roundtrip(self):
        for lhs, rhs, relation in original.mathematical_goldens():
            words = (reference.encode_signed(lhs), reference.encode_signed(rhs))
            wanted = (reference.MASK if relation == -1 else relation,
                      int(relation > 0), int(relation < 0))
            for entry, value in zip(adapter.EXPORTS, wanted, strict=True):
                case = {"entry": entry, "args": words, "output_index": None}
                result, unchanged = adapter.expected(case)
                self.assertEqual((result, unchanged), (value, words))
                wire = json.loads(json.dumps({"args": words, "result": result}))
                self.assertEqual(tuple(wire["args"]), words)
                self.assertEqual(type(wire["result"]), int)
                self.assertEqual(wire["result"], value)
        case = {"entry": adapter.EXPORTS[0], "args": (reference.MASK, 0),
                "output_index": None}
        self.assertEqual(adapter.expected(case), (reference.MASK, (reference.MASK, 0)))
        EVIDENCE["literal_pairs"] = len(original.mathematical_goldens())
        EVIDENCE["compare_negative_one_preserves_all_64_bits"] = True

    def test_invalid_arguments_and_output_views_refused(self):
        valid = {"entry": adapter.EXPORTS[0], "args": (0, 0), "output_index": None}
        for arguments in ((), (0,), (0, 0, 0), [0, 0], b"00", None):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                adapter.expected({**valid, "args": arguments})
        for bad in (-1, 1 << 64, True, False, 0.0, None, "1", b"1"):
            for arguments in ((bad, 0), (0, bad)):
                with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                    adapter.expected({**valid, "args": arguments})
        for output in (0, 1, 2, False, b"", []):
            with self.subTest(output=output), self.assertRaises(ValueError):
                adapter.expected({**valid, "output_index": output})
        for entry in ("", "unknown", 0, None):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                adapter.expected({**valid, "entry": entry})
        for case in (None, [], {k: v for k, v in valid.items() if k != "output_index"}):
            with self.subTest(case=case), self.assertRaises(ValueError):
                adapter.expected(case)

    def test_changed_original_identity_or_encoding_refused(self):
        for field, value in (("id", ""), ("id", False), ("entry", "unknown"),
                             ("arguments", (True, 0)), ("arguments", [0, 0]),
                             ("expected_encoding", "errno")):
            rows = list(self.originals)
            rows[0] = {**rows[0], field: value}
            with self.subTest(field=field, value=value):
                self.reject_originals(rows)
        self.reject_originals([None])
        EVIDENCE["identity_and_encoding_refusals"] = 7

    def test_changed_original_goldens_refused(self):
        for index in (0, 1, 2, len(self.originals) - 1):
            old = self.originals[index]
            rows = list(self.originals)
            rows[index] = {**old, "expected_return": old["expected_return"] ^ 1}
            self.reject_originals(rows)
        zero_index = next(i for i, row in enumerate(self.originals)
                          if row["expected_return"] == 0)
        rows = list(self.originals)
        rows[zero_index] = {**rows[zero_index], "expected_return": False}
        self.reject_originals(rows)
        negative_index = next(i for i, row in enumerate(self.originals)
                              if row["expected_return"] == reference.MASK)
        rows = list(self.originals)
        rows[negative_index] = {**rows[negative_index], "expected_return": (1 << 32) - 1}
        self.reject_originals(rows)
        EVIDENCE["golden_refusals"] = 6

    def test_duplicate_original_ids_and_vectors_refused(self):
        self.reject_originals((*self.originals, self.originals[0]))
        changed_id = {**self.originals[0], "id": self.originals[0]["id"] + "-duplicate"}
        self.reject_originals((*self.originals, changed_id))
        EVIDENCE["uniqueness_refusals"] = 2

    def test_exact_mixed_abi_metadata(self):
        contract = json.loads((ROOT / author.ABI).read_bytes())
        self.assertEqual(contract["linux_reference"],
                         {"commit": author.LINUX_COMMIT, "lock": author.LOCK})
        self.assertEqual(contract["exports"], author.make_abi(
            (ROOT / author.SOURCE).read_text())["exports"])
        self.assertEqual([row["name"] for row in contract["exports"]], list(adapter.EXPORTS))
        self.assertEqual([row["result_code"] for row in contract["exports"]], [1, 5, 5])
        self.assertEqual([row["result"] for row in contract["exports"]], ["u64", "bool", "bool"])
        self.assertNotIn("canonical_result_values", contract["exports"][0])
        for row in contract["exports"]:
            self.assertEqual(row["parameter_codes"], [1, 1])
            self.assertEqual(row["scalar_register_words"], 2)
            self.assertEqual(row["effect_mask"], 0)
            self.assertEqual(row["metadata_contract"], 1)
        for row in contract["exports"][1:]:
            self.assertEqual(row["canonical_result_values"], [0, 1])
            self.assertTrue(all(type(value) is int for value in row["canonical_result_values"]))
        self.assertEqual(contract["exports"][0]["canonical_raw_returns"],
                         [0, 1, reference.MASK])
        EVIDENCE["result_codes"] = [1, 5, 5]

    def test_complete_linux_metadata_paths(self):
        lock = json.loads((ROOT / author.LOCK).read_bytes())
        self.assertEqual(lock["commit"], author.LINUX_COMMIT)
        self.assertEqual(set(lock["files"]), set(author.LINUX_PINS))
        for name, row in lock["files"].items():
            self.assertEqual(row["local_path"], name)
            self.assertEqual(row["path"], name)
            self.assertEqual({key: value for key, value in row.items() if key != "local_path"},
                             author.LINUX_PINS[name])
            path = ROOT / row["local_path"]
            self.assertEqual(path.resolve(strict=True), path)
            self.assertFalse(path.is_symlink())
            self.assertEqual(author.identity(path.read_bytes()),
                             {key: row[key] for key in ("bytes", "sha256", "git_blob")})
        EVIDENCE["unchanged_full_linux_files"] = len(lock["files"])

    def test_original_semantic_sources_and_controls_unchanged(self):
        pins = {
            author.SOURCE: "dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce",
            author.REFERENCE: "89a0cfbb296b85d14cd462cd147e55fbc3a2729e2081aaa1f64d95101edebf95",
            author.CASES: "3f22a68985981a8606910db617af8e4bd2156f62cd72d5315ea51f1a0dc8425c",
            author.TEXT: "7a2493c084239f2efbee2ddce5a204fa4008d2bed76b7e30310a1ea0591f8403",
            author.TEST: "4a871fe6ba01fbe26a8bd06b45a749cd90884c369f3d3fd1e192cfafa54b8828",
        }
        for name, wanted in pins.items():
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), wanted)
        tree = ast.parse((ROOT / author.TEST).read_bytes())
        old_class = next(node for node in tree.body
                         if isinstance(node, ast.ClassDef) and node.name == "KtimeOrderTests")
        self.assertEqual(sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                             for node in old_class.body), 19)
        EVIDENCE["original_control_methods_retained"] = 19

    def test_pure_adapter_sources_and_summary(self):
        raw = (ROOT / ADAPTER).read_bytes()
        tree = ast.parse(raw)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            if isinstance(node, ast.ImportFrom):
                imported.add(node.module)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {"eval", "exec", "compile", "open", "__import__"})
        self.assertEqual(imported, {"__future__", "linux_ktime_order_v1_cases",
                                    "linux_ktime_order_v1_reference"})
        for name in (TEST, DOC):
            self.assertGreater(len((ROOT / name).read_bytes()), 0)
        summary = adapter.corpus_summary()
        self.assertEqual(summary["vectors"], 8475)
        self.assertEqual(summary["unique_case_ids"], 8475)
        self.assertEqual(summary["unique_entry_argument_vectors"], 8475)
        self.assertEqual(summary["unique_ordered_argument_pairs"], 2825)
        self.assertEqual(summary["exports"], {name: 2825 for name in adapter.EXPORTS})
        self.assertEqual(summary["scalar_argument_words"], 2)
        self.assertEqual(summary["output_buffers"], 0)
        self.assertEqual(summary["result_codes"], [1, 5, 5])
        EVIDENCE["corpus_summary"] = summary


if __name__ == "__main__":
    unittest.main(verbosity=2)
