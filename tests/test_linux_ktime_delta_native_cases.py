#!/usr/bin/env python3
"""Bounded pure-data controls for the frozen ktime delta corpus adapter."""
from __future__ import annotations

import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_ktime_delta_native_cases as adapter
import linux_ktime_delta_v1_cases as original
import linux_ktime_delta_v1_reference as reference

ADAPTER = "tests/linux_ktime_delta_native_cases.py"
CONTROL = "tests/test_linux_ktime_delta_native_cases.py"
DOC = "docs/native-linux-ktime-delta-v1-adapter.md"
ABI = "compatibility/native-linux-ktime-delta-v1-abi.json"
LOCK = "compatibility/native-linux-ktime-delta-v1-linux-source-lock.json"
AUTHOR = "tools/author_linux_ktime_delta_v1.py"
EVIDENCE = {}


class KtimeDeltaAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.originals = original.cases()
        cls.rows = list(adapter.selected_cases())

    def test_complete_original_corpus_and_labels_preserved(self):
        self.assertEqual(adapter.EXPORTS, reference.EXPORTS)
        self.assertEqual(len(self.rows), 3314)
        self.assertEqual(len({row["id"] for row in self.rows}), 3314)
        for row, old in zip(self.rows, self.originals, strict=True):
            self.assertEqual(set(row), {"id", "category", "entry", "args", "output_index"})
            self.assertEqual((row["id"], row["category"], row["entry"]),
                             (old["id"], old["category"], old["entry"]))
            self.assertIs(type(row["args"]), tuple)
            self.assertEqual(row["args"], tuple(old["arguments"]))
            self.assertIsNone(row["output_index"])
            result, preserved = adapter.expected(row)
            self.assertIs(type(result), int)
            self.assertEqual(preserved, row["args"])
            self.assertEqual(result, old["expected"])
            self.assertEqual(result, reference.expected(row["entry"], *row["args"]))
        EVIDENCE["original_rows_compared"] = len(self.rows)

    def test_duplicate_stimuli_are_not_deduplicated(self):
        old = Counter((row["entry"], tuple(row["arguments"])) for row in self.originals)
        new = Counter((row["entry"], row["args"]) for row in self.rows)
        self.assertEqual(new, old)
        self.assertLess(len(new), len(self.rows))
        self.assertTrue(any(count > 1 for count in new.values()))
        self.assertEqual([row["id"] for row in self.rows],
                         [row["id"] for row in self.originals])
        EVIDENCE["unique_vectors"] = len(new)
        EVIDENCE["repeated_vector_rows_retained"] = len(self.rows) - len(new)

    def test_literal_signed_results_and_unsigned_json_roundtrip(self):
        minimum_micro = 18437520701672696841
        minimum_milli = 18446734850337514762
        goldens = (
            (0, 0, 0, 0),
            (1000, 0, 1, 0),
            (0, 1000, reference.MASK, 0),
            (1000000, 0, 1000, 1),
            (0, 1000000, reference.MODULUS - 1000, reference.MASK),
            (reference.HALF, 0, minimum_micro, minimum_milli),
            (0, reference.HALF, minimum_micro, minimum_milli),
            (reference.HALF - 1, reference.MASK, minimum_micro, minimum_milli),
            (1000, 999, 0, 0),
            (999, 1000, 0, 0),
        )
        for later, earlier, us, ms in goldens:
            for entry, wanted in zip(adapter.EXPORTS, (us, ms), strict=True):
                case = {"entry": entry, "args": (later, earlier), "output_index": None}
                result, words = adapter.expected(case)
                self.assertEqual((result, words), (wanted, (later, earlier)))
                wire = json.loads(json.dumps({"args": words, "result": result}))
                self.assertEqual(tuple(wire["args"]), words)
                self.assertIs(type(wire["result"]), int)
                self.assertEqual(wire["result"], wanted)
        EVIDENCE["literal_raw_results_checked"] = 2 * len(goldens)

    def test_expected_delegates_to_independent_reference_without_cached_golden(self):
        case = {"entry": adapter.EXPORTS[0], "args": (0, 1000),
                "output_index": None, "expected": 0}
        self.assertEqual(adapter.expected(case), (reference.MASK, (0, 1000)))
        tree = ast.parse((ROOT / ADAPTER).read_bytes())
        function = next(node for node in tree.body
                        if isinstance(node, ast.FunctionDef) and node.name == "expected")
        returned = next(node for node in function.body if isinstance(node, ast.Return))
        direct = returned.value.elts[0]
        self.assertIsInstance(direct, ast.Call)
        self.assertIsInstance(direct.func, ast.Attribute)
        self.assertEqual((direct.func.value.id, direct.func.attr), ("reference", "expected"))
        self.assertFalse(any(isinstance(node, (ast.BinOp, ast.UnaryOp))
                             for node in ast.walk(function)))
        EVIDENCE["independent_reference_direct_call"] = True

    def test_invalid_scalar_types_and_ranges_refused(self):
        valid = {"entry": adapter.EXPORTS[0], "args": (0, 0), "output_index": None}
        refusals = 0
        for bad in (-1, reference.MODULUS, True, False, 0.0, None, "1", b"1"):
            for words in ((bad, 0), (0, bad)):
                with self.subTest(words=words), self.assertRaises(ValueError):
                    adapter.expected({**valid, "args": words})
                refusals += 1
        for words in ((), (0,), (0, 0, 0), [0, 0], b"00", None):
            with self.subTest(words=words), self.assertRaises(ValueError):
                adapter.expected({**valid, "args": words})
            refusals += 1
        EVIDENCE["scalar_domain_refusals"] = refusals

    def test_invalid_entries_outputs_and_missing_fields_refused(self):
        valid = {"entry": adapter.EXPORTS[0], "args": (0, 0), "output_index": None}
        refusals = 0
        for entry in ("", "unknown", 0, None, False):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                adapter.expected({**valid, "entry": entry})
            refusals += 1
        for output in (0, 1, 2, False, b"", []):
            with self.subTest(output=output), self.assertRaises(ValueError):
                adapter.expected({**valid, "output_index": output})
            refusals += 1
        for case in (None, [], {}, {key: value for key, value in valid.items()
                                    if key != "output_index"}):
            with self.subTest(case=case), self.assertRaises(ValueError):
                adapter.expected(case)
            refusals += 1
        EVIDENCE["entry_output_shape_refusals"] = refusals

    def test_changed_original_identity_or_argument_shape_refused(self):
        first = self.originals[0]
        refusals = 0
        for field, value in (("id", ""), ("id", False), ("category", ""),
                             ("category", None), ("entry", "unknown"),
                             ("arguments", (0, 0)), ("arguments", []),
                             ("arguments", [True, 0])):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                adapter.adapt_case({**first, field: value})
            refusals += 1
        with self.assertRaises(ValueError):
            adapter.adapt_case(None)
        EVIDENCE["original_shape_refusals"] = refusals + 1

    def test_changed_original_full_word_goldens_refused(self):
        refusals = 0
        for index in (0, 1, len(self.originals) // 2, len(self.originals) - 1):
            row = self.originals[index]
            with self.subTest(index=index), self.assertRaises(ValueError):
                adapter.adapt_case({**row, "expected": row["expected"] ^ 1})
            refusals += 1
        zero = next(row for row in self.originals if row["expected"] == 0)
        with self.assertRaises(ValueError):
            adapter.adapt_case({**zero, "expected": False})
        negative = next(row for row in self.originals if row["expected"] > reference.HALF)
        with self.assertRaises(ValueError):
            adapter.adapt_case({**negative, "expected": negative["expected"] & 0xffffffff})
        EVIDENCE["full_word_golden_refusals"] = refusals + 2

    def test_incomplete_or_duplicate_identity_corpus_refused(self):
        saved = original.cases
        duplicate = list(self.originals)
        duplicate[-1] = {**duplicate[-1], "id": duplicate[0]["id"]}
        scenarios = (self.originals[:-1], self.originals + [self.originals[0]],
                     tuple(self.originals), duplicate)
        try:
            for index, rows in enumerate(scenarios):
                original.cases = lambda rows=rows: rows
                with self.subTest(index=index), self.assertRaises(ValueError):
                    list(adapter.selected_cases())
        finally:
            original.cases = saved
        self.assertIs(original.cases, saved)
        self.assertEqual(list(adapter.selected_cases()), self.rows)
        EVIDENCE["corpus_refusals"] = len(scenarios)

    def test_fresh_rows_do_not_mutate_original_corpus(self):
        before = original.cases()
        first_pass = list(adapter.selected_cases())
        first_pass[0]["args"] = (reference.MASK, reference.MASK)
        first_pass[0]["id"] = "changed only in local result"
        first_pass[0]["category"] = "changed only in local result"
        self.assertEqual(original.cases(), before)
        self.assertEqual(list(adapter.selected_cases()), self.rows)
        valid = {"entry": adapter.EXPORTS[0], "args": (0, 1000),
                 "output_index": None}
        before_case = dict(valid)
        adapter.expected(valid)
        self.assertEqual(valid, before_case)
        EVIDENCE["original_corpus_and_input_rows_unchanged"] = True

    def test_existing_abi_and_linux_lock_already_match_native_reader_shape(self):
        contract = json.loads((ROOT / ABI).read_bytes())
        self.assertEqual(contract["profile"], "hepta.hia.program.disjoint.v1")
        self.assertEqual(contract["imports"], [])
        self.assertEqual(contract["import_count"], 0)
        self.assertEqual(contract["export_count"], 2)
        self.assertEqual([row["name"] for row in contract["exports"]], list(adapter.EXPORTS))
        for row in contract["exports"]:
            self.assertEqual(row["parameter_codes"], [1, 1])
            self.assertEqual(row["result"], "u64")
            self.assertEqual(row["result_code"], 1)
            self.assertEqual(row["effect_mask"], 8)
            self.assertEqual(row["scalar_register_words"], 2)
            self.assertEqual(row["metadata_contract"], 1)
        self.assertEqual(contract["linux_reference"]["lock"], LOCK)
        lock = json.loads((ROOT / LOCK).read_bytes())
        self.assertEqual(lock["commit"], contract["linux_reference"]["commit"])
        self.assertEqual(len(lock["files"]), 12)
        for row in lock["files"]:
            self.assertEqual(row["local_path"], row["path"])
            self.assertEqual(len((ROOT / row["local_path"]).read_bytes()), row["bytes"])
            self.assertEqual(hashlib.sha256((ROOT / row["local_path"]).read_bytes()).hexdigest(),
                             row["sha256"])
        # Read the deterministic template as a literal; do not execute the author.
        tree = ast.parse((ROOT / AUTHOR).read_bytes())
        template = next(ast.literal_eval(node.value) for node in tree.body
                        if isinstance(node, ast.Assign)
                        and any(isinstance(target, ast.Name) and target.id == "ABI_TEMPLATE"
                                for target in node.targets))
        authored = json.loads(template)
        self.assertEqual(authored["exports"], contract["exports"])
        self.assertEqual(authored["linux_reference"], contract["linux_reference"])
        EVIDENCE["existing_abi_and_lock_need_no_semantic_or_schema_edit"] = True

    def test_pure_imports_and_complete_corpus_summary(self):
        tree = ast.parse((ROOT / ADAPTER).read_bytes())
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.add(node.module)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {"eval", "exec", "compile", "open", "__import__"})
        self.assertEqual(imports, {"__future__", "linux_ktime_delta_v1_cases",
                                  "linux_ktime_delta_v1_reference"})
        summary = adapter.corpus_summary()
        self.assertEqual(summary["vectors"], 3314)
        self.assertEqual(summary["unique_case_ids"], 3314)
        self.assertEqual(summary["exports"], {entry: 1657 for entry in adapter.EXPORTS})
        self.assertEqual(summary["categories"], {
            "explicit-boundary": 40, "signed-anchor-product": 1458,
            "all-bit-positions": 512, "translated-division-cut": 792,
            "deterministic-full-word-pairs": 512})
        self.assertEqual(summary["scalar_argument_words"], 2)
        self.assertEqual(summary["output_buffers"], 0)
        self.assertEqual(summary["result_codes"], [1, 1])
        self.assertEqual(summary["argument_order"], ["later", "earlier"])
        self.assertGreater(len((ROOT / DOC).read_bytes()), 0)
        EVIDENCE["corpus_summary"] = summary


if __name__ == "__main__":
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    unittest.main(verbosity=2)
