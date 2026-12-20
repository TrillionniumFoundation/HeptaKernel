#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep the historical wait4/rusage graph separate from the new wait owner."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import task_wait4_rusage_v1_providers as subject
import task_wait4_rusage_step_build_support as native


class HistoricalProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract = json.loads(subject.MANIFEST.read_bytes())

    def test_original_graph_and_contract_preserved(self):
        result = subject.check()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["graph"], dict(objects=4, abi_records=14, exports=9,
                                              external_relocations=5, metadata_bytes=4608))
        self.assertTrue(result["original_step_contract_unchanged"])
        self.assertFalse(result["qualification_transferred_to_new_owner"])

    def test_actual_build_uses_named_four_export_owner(self):
        binding = native.source_binding()
        self.assertEqual(len(native.owner.EXPORTS), 4)
        self.assertEqual(len(native.EXPORTS), 9)
        self.assertEqual(native.SOURCES["owner"], subject.resolve("src/task_terminal_wait.hepta"))
        self.assertNotEqual(native.SOURCES["owner"], ROOT / "src/task_terminal_wait.hepta")
        self.assertEqual(native.planner.ABI, subject.resolve("compatibility/task-wait4-plan-abi.json"))
        self.assertEqual(binding["providers"]["owner"]["source"]["sha256"],
                         subject.FIXTURE_HASHES["src/task_terminal_wait.hepta"])

    def test_fixture_mutation_refused(self):
        for name, expected in self.contract["fixtures"].items():
            raw = subject.resolve(name).read_bytes()
            with self.subTest(name=name), self.assertRaises(AssertionError):
                subject.check_identity(raw + b"\n", expected)

    def test_support_checks_cannot_be_removed(self):
        name = "tests/task_terminal_wait_v1_build_support.py"
        raw = (ROOT / name).read_bytes()
        altered = raw.replace(b"    assert c['graph']==dict(objects=1,abi_records=4,external_relocations=0,object_capacity=24)\n", b"", 1)
        self.assertNotEqual(raw, altered)
        contract = copy.deepcopy(self.contract["supports"][name])
        contract["current"] = subject.identity(altered)
        with self.assertRaises(AssertionError):
            subject.restore_support(name, altered, contract)

    def test_new_owner_cannot_be_substituted_in_support_mapping(self):
        name = "tests/task_wait4_plan_v1_build_support.py"
        raw = (ROOT / name).read_bytes()
        altered = raw.replace(b"import task_terminal_wait_v1_build_support as owner",
                              b"import task_terminal_wait_build_support as owner", 1)
        self.assertNotEqual(raw, altered)
        contract = copy.deepcopy(self.contract["supports"][name])
        contract["current"] = subject.identity(altered)
        with self.assertRaises(AssertionError):
            subject.restore_support(name, altered, contract)

    def test_ordinary_inputs_keep_current_paths(self):
        self.assertEqual(subject.resolve("src/task_rusage_values.hepta"), ROOT / "src/task_rusage_values.hepta")
        self.assertEqual(subject.resolve(subject.STEP_CONTRACT), ROOT / subject.STEP_CONTRACT)
        with self.assertRaises(AssertionError):
            subject.resolve("../outside-fixture")


if __name__ == "__main__":
    unittest.main(verbosity=2)
