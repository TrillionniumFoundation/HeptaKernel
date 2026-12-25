#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Shared29 bitmap routing, full-source preservation and observer controls."""
from __future__ import annotations

import ast
from collections import Counter
import copy
from pathlib import Path
import sys
import unittest

if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("Use python -I -S -B")
if sys.flags.optimize or not __debug__:
    raise SystemExit("Integration controls require assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_bitmap_native_integration as integration
import linux_time64_native as native


def definitions(text):
    lines = text.splitlines(keepends=True)
    return {node.name: "".join(lines[node.lineno - 1:node.end_lineno])
            for node in ast.parse(text).body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef))}


def assignments(text, name):
    nodes = [node.value for node in ast.parse(text).body if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    assert len(nodes) == 1
    return ast.literal_eval(nodes[0])


def original_alignment(text):
    node = next(node for node in ast.parse(text).body
                if isinstance(node, ast.FunctionDef) and node.name == "campaign_alignments")
    namespace = {"ALIGNMENTS": native.ALIGNMENTS}
    exec(compile(ast.Module(body=[node], type_ignores=[]), "original-alignment-function", "exec"), namespace)
    return namespace["campaign_alignments"]


def observation(subject, case, alignment):
    result, arguments = subject["cases"].expected(case)
    roots = []
    for index, value in enumerate(case["args"]):
        if type(value) is int:
            continue
        prefix = native.guard(index, 0, native.GUARD + alignment)
        suffix = native.guard(index, 1, native.GUARD)
        base = 0x10000 + index * 0x10000
        roots.append({"index": index, "allocation_address": base,
                      "address": base + len(prefix),
                      "before_hex": (prefix + bytes(value) + suffix).hex(),
                      "after_hex": (prefix + bytes(arguments[index]) + suffix).hex()})
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": result, "arguments": native.encoded_arguments(case["args"]), "roots": roots}


class BitmapNativeIntegrationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "tests/linux_time64_native.py").read_text()
        cls.parent = (ROOT / "tests/fixtures/linux_bitmap_pos_to_ord_native_adapter/linux_time64_native.shared27.py.txt").read_text()
        cls.subjects = {name: native.component(name) for name in ("bitmap_pos_to_ord", "bitmap_replace")}
        cls.rows = {name: native.validate_cases(subject) for name, subject in cls.subjects.items()}

    def test_01_complete_original_inverses_and_exact_current_sources(self):
        for row in integration.plan()["files"]:
            raw = (ROOT / row["path"]).read_bytes()
            parent = integration.restore(raw, row)
            self.assertEqual(integration.identity(parent), row["parent"])
            self.assertEqual(integration.parent_bytes_if_current(raw), parent)
            self.assertEqual(integration.parent_bytes_if_current(parent), parent)
            for position in (0, len(raw) // 2, len(raw) - 1):
                changed = bytearray(raw); changed[position] ^= 1
                with self.assertRaises(AssertionError):
                    integration.restore(bytes(changed), row)
                self.assertEqual(integration.parent_bytes_if_current(bytes(changed)), bytes(changed))
        self.assertEqual(integration.parent_text_if_current(self.source), self.parent)

    def test_02_all_original_routes_and_machine_functions_are_unchanged(self):
        previous = assignments(self.parent, "COMPONENTS")
        self.assertEqual(len(previous), 27)
        self.assertEqual(native.COMPONENTS, previous | {
            "bitmap_pos_to_ord": "linux_bitmap_pos_to_ord_v1",
            "bitmap_replace": "linux_bitmap_replace_v1"})
        self.assertEqual(native.CORPUS_MODULES, assignments(self.parent, "CORPUS_MODULES") | {
            name: ("linux_" + name + "_native_cases",) * 2 for name in self.subjects})
        old, current = definitions(self.parent), definitions(self.source)
        self.assertEqual(set(old), set(current))
        for name in old.keys() - {"source_paths", "campaign_alignments"}:
            self.assertEqual(current[name], old[name], name)
        self.assertEqual(len(old.keys() - {"source_paths", "campaign_alignments"}), 37)

    def test_03_old_alignments_retained_and_new_offsets_complete(self):
        original = original_alignment(self.parent)
        for name in assignments(self.parent, "COMPONENTS"):
            for codes in ([1], [6], [7], [6, 1, 1], [7, 1, 1, 1]):
                subject = {"name": name, "exports": [{"parameter_codes": codes}]}
                self.assertEqual(native.campaign_alignments(subject), original(subject), (name, codes))
        for subject in self.subjects.values():
            self.assertEqual(native.campaign_alignments(subject), tuple(range(8)))
            self.assertIs(subject["cases"], subject["reference"])

    def test_04_complete_ordered_corpora_and_status_census(self):
        expected = {
            "bitmap_pos_to_ord": (5316, {0xffffffffffffffff: 2716, 0xffffffffffffffea: 1482}),
            "bitmap_replace": (3328, {0: 2929, 0xffffffffffffffea: 399}),
        }
        for name, subject in self.subjects.items():
            rows = self.rows[name]
            self.assertEqual(len(rows), expected[name][0])
            self.assertEqual(len({case["id"] for case in rows}), len(rows))
            self.assertEqual(Counter(case["entry"] for case in rows),
                             {export["name"]: len(rows) // 2 for export in subject["exports"]})
            counts = Counter(subject["cases"].expected(case)[0] for case in rows)
            for result, count in expected[name][1].items():
                self.assertEqual(counts[result], count, (name, result))
            self.assertTrue(all(case["id"].startswith("%06d/" % index)
                                for index, case in enumerate(rows)))

    def test_05_source_closures_bind_original_hia_and_author_inputs(self):
        for name, subject in self.subjects.items():
            paths = set(native.source_paths(subject))
            pins = subject["cases"].author_data_paths(ROOT, component=name)
            self.assertTrue(set(pins) <= paths)
            self.assertIn(subject["source"], paths)
            self.assertIn(subject["abi"], paths)
            self.assertIn(ROOT / "tests/linux_time64_native.py", paths)
            self.assertEqual(subject["contract"]["source_identity"]["sha256"],
                             native.sha(subject["source"].read_bytes()))
            self.assertEqual(subject["contract"]["imports"], [])
            self.assertEqual(len(subject["exports"]), 2)

    def test_06_current_observer_checks_whole_roots_for_all_eight_offsets(self):
        for name, subject in self.subjects.items():
            samples = self.rows[name][::max(1, len(self.rows[name]) // 128)]
            for case in samples:
                for alignment in range(8):
                    observed = observation(subject, case, alignment)
                    self.assertGreater(native.validate_observation(case, alignment, observed, subject), 0)
                    for key in ("before_hex", "after_hex"):
                        altered = copy.deepcopy(observed)
                        payload = bytearray.fromhex(altered["roots"][0][key])
                        payload[-1] ^= 1
                        altered["roots"][0][key] = payload.hex()
                        with self.assertRaises(AssertionError):
                            native.validate_observation(case, alignment, altered, subject)

    def test_07_raw_scalar_words_and_refused_results_are_bound(self):
        for name, subject in self.subjects.items():
            case = next(row for row in self.rows[name]
                        if subject["cases"].expected(row)[0] == 0xffffffffffffffea)
            observed = observation(subject, case, 7)
            self.assertGreater(native.validate_observation(case, 7, observed, subject), 0)
            for index, value in enumerate(case["args"]):
                if type(value) is int:
                    altered = copy.deepcopy(observed)
                    altered["arguments"][index]["word"] ^= 1 << 63
                    with self.assertRaises(AssertionError):
                        native.validate_observation(case, 7, altered, subject)
            altered = copy.deepcopy(observed); altered["result"] = True
            with self.assertRaises(AssertionError):
                native.validate_observation(case, 7, altered, subject)

    def test_08_make_stages_build_host_and_saved_in_order(self):
        make = (ROOT / "tools/linux_time64_native.mk").read_text()
        parent = integration.parent_text_if_current(make)
        self.assertTrue(make.startswith(parent))
        added = make[len(parent):]
        self.assertIn("qualify-linux-bitmap-native: check-linux-bitmap-native-controls", added)
        self.assertIn("for component in bitmap_pos_to_ord bitmap_replace", added)
        stages = [added.index(name) for name in ("build-linux-time64-native", "run-linux-time64-native",
                                                "verify-linux-time64-native")]
        self.assertEqual(stages, sorted(stages))
        self.assertEqual(added.count('TIME64_NATIVE_COMPONENT="$$component"'), 3)
        self.assertEqual(added.count("--no-print-directory -f tools/linux_time64_native.mk"), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
