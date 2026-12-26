#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied-data controls for runtime102 consumer selection; no guest credit."""
from __future__ import annotations
import contextlib
import copy
import io
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_matrix_support as roles
import test_guest_disk_init_fault_controls_matrix as runner
import test_guest_disk_init_device_prepare_string_v1 as matrix


def built_report():
    return dict(schema=roles.RUNTIME_SCHEMA, status="BUILT", runtime_qualified=False,
        default_profile_changed=False, full_linux_acceptance="HOLD", native_linked_object_count=102,
        guest_executions=0, privileged_host_calls=0, original101_verifier_completed=True,
        executable={"image": {"path": "/candidate/kernel.elf", "bytes": 17, "sha256": "candidate"}})


def report(names=None):
    rows = []
    for case in matrix.cases(names):
        if case["group"] == "process":
            calls, returns = 25, 24
        elif case["kind"] in ("positive", "timer"):
            calls = returns = 66 if case["variant"] == "a" else 88
        else:
            calls = returns = 0
        counters = dict(actual_syscalls=calls, completed_returns=returns)
        result = counters if case["group"] == "timer" else dict(observations=counters)
        rows.append(dict(case=case, result=result))
    counts = [matrix.execution_counts(row["case"], row["result"]) for row in rows]
    return dict(runtime_image=built_report()["executable"]["image"], default_profile_changed=False,
        runtime_qualified=False, full_linux_acceptance="HOLD", full_runtime_consumer_matrix_qualified=False,
        prior_guest_credit_transferred=False, validator_functions_replaced=False,
        historical_reports_rewritten=False, privileged_host_calls=0, candidate_native_objects=102,
        selected_cases=names, results=rows, boots=len(rows), actual_syscalls=sum(row[0] for row in counts),
        completed_returns=sum(row[1] for row in counts),
        case_groups={group: sum(row["case"]["group"] == group for row in rows) for group in roles.GROUPS},
        full_baseline34_matrix_qualified=matrix.cases(names) == matrix.cases())


class ScopeControls(unittest.TestCase):
    def test_complete_consumer_matrix_has_independent_expected_totals(self):
        value = report()
        self.assertEqual((value["boots"], value["actual_syscalls"], value["completed_returns"]), (34, 1074, 1068))
        self.assertEqual(value["case_groups"], dict(writable=12, readonly=12, process=6, timer=4))
        self.assertEqual(roles.scope(value, built_report(), matrix), matrix.cases())

    def test_filtered_smoke_cannot_acquire_full_matrix_credit(self):
        value = report(["readonly-pc-a"])
        self.assertEqual(len(roles.scope(value, built_report(), matrix)), 1)
        value["full_baseline34_matrix_qualified"] = True
        with self.assertRaisesRegex(ValueError, "promoted"):
            roles.scope(value, built_report(), matrix)

    def test_scope_cannot_promote_runtime_or_transfer_previous_guest_credit(self):
        for key, change in (("runtime_qualified", True), ("default_profile_changed", True),
                ("full_runtime_consumer_matrix_qualified", True), ("prior_guest_credit_transferred", True),
                ("validator_functions_replaced", True), ("historical_reports_rewritten", True),
                ("privileged_host_calls", 1), ("candidate_native_objects", 103), ("full_linux_acceptance", "PASS")):
            value = report()
            value[key] = change
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "scope"):
                roles.scope(value, built_report(), matrix)

    def test_totals_inventory_and_image_cannot_be_rebound(self):
        for mutation in (lambda value: value.update(boots=35),
                         lambda value: value.update(actual_syscalls=1075),
                         lambda value: value.update(completed_returns=1074),
                         lambda value: value["results"].reverse(),
                         lambda value: value["results"].append(copy.deepcopy(value["results"][0])),
                         lambda value: value.update(runtime_image={"path": "/original101/kernel.elf"}),
                         lambda value: value["case_groups"].update(timer=3)):
            value = report()
            mutation(value)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                roles.scope(value, built_report(), matrix)

    def test_boolean_counts_are_not_integer_evidence(self):
        value = report(["readonly-pc-a"])
        value["boots"] = True
        with self.assertRaisesRegex(ValueError, "totals"):
            roles.scope(value, built_report(), matrix)
        for key in ("guest_executions", "privileged_host_calls"):
            built = built_report()
            built[key] = False
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "scope"):
                roles.built_scope(built)

    def test_other_runtime_schemas_cannot_be_selected_as_runtime102(self):
        for schema, count in (("heptakernel.disk-init-runtime-build.v1", 101),
                ("heptakernel.disk-init-device-prepare-string-runtime.v1", 103)):
            built = built_report()
            built.update(schema=schema, native_linked_object_count=count)
            with self.subTest(schema=schema), self.assertRaises(ValueError):
                roles.built_scope(built)


class SelectionControls(unittest.TestCase):
    def test_named_groups_and_smoke_use_the_original_closed_matrix(self):
        selected, cases = roles.selected_cases(matrix, groups=["timer", "process"])
        self.assertEqual(len(selected), 10)
        self.assertEqual(cases, [row for row in matrix.cases() if row["group"] in ("timer", "process")])
        self.assertEqual(roles.selected_cases(matrix, smoke=True),
                         (["readonly-pc-a"], matrix.cases(["readonly-pc-a"])))
        self.assertEqual(roles.selected_cases(matrix), (None, matrix.cases()))

    def test_ambiguous_empty_unknown_and_duplicate_selections_fail(self):
        for options in (dict(names=["readonly-pc-a"], groups=["timer"]), dict(smoke=True, groups=["timer"]),
                dict(groups=[]), dict(groups=["timer", "timer"]), dict(groups=["unknown"]),
                dict(names=[]), dict(names=["readonly-pc-a", "readonly-pc-a"]), dict(names=["unknown"])):
            with self.subTest(options=options), self.assertRaises((ValueError, AssertionError)):
                roles.selected_cases(matrix, **options)

    def test_abbreviated_report_flags_and_mixed_modes_fail_in_argparse(self):
        for args in (["--runtime-r", "/candidate/report.json"],
                     ["--case", "readonly-pc-a", "--group", "timer"],
                     ["--smoke", "--case", "readonly-pc-a"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parser().parse_args(args)

    def test_duplicate_json_and_nonfinite_values_fail_before_selection(self):
        for raw in ('{"schema":"one","schema":"two"}', '{"count":NaN}', '{"count":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                roles.strict_json(raw)


class SourceRoleControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="runtime102-role-control-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.reviewed = self.root / "reviewed"
        self.retained = self.root / "retained"
        for base in (self.reviewed, self.retained):
            (base / "tools").mkdir(parents=True)
            (base / roles.BUILDER).write_text("RETAINED_CODE = 17\n")
        self.patch = mock.patch.object(roles, "ROOT", self.reviewed)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.row = roles.identity(self.retained / roles.BUILDER)
        self.built = dict(source_inputs={self.row["path"]: self.row})

    def test_report_bound_source_retains_its_absolute_identity(self):
        self.assertEqual(roles.source_role(self.built, roles.BUILDER), self.row)
        self.assertNotEqual(self.row["path"], str(self.reviewed / roles.BUILDER))

    def test_missing_or_multiple_same_suffix_sources_are_rejected(self):
        for inputs in ({}, {"first": self.row, "second": self.row}):
            with self.subTest(inputs=inputs), self.assertRaisesRegex(ValueError, "ambiguous"):
                roles.source_role(dict(source_inputs=inputs), roles.BUILDER)

    def test_changed_retained_code_fails_even_with_recomputed_receipt(self):
        (self.retained / roles.BUILDER).write_text("raise RuntimeError('must not execute')\n")
        self.row = roles.identity(self.retained / roles.BUILDER)
        with self.assertRaisesRegex(ValueError, "differs from this adapter"):
            roles.source_role(dict(source_inputs={self.row["path"]: self.row}), roles.BUILDER)

    def test_changed_bytes_and_incomplete_receipts_fail(self):
        for row in (dict(self.row, sha256="wrong"), {"path": self.row["path"]}, dict(self.row, extra=True)):
            with self.subTest(row=row), self.assertRaises(ValueError):
                roles.read_receipt(row)

    def test_cached_module_from_another_role_is_never_replaced(self):
        name = "_runtime102_test_foreign_role"
        foreign = types.SimpleNamespace(__file__=str(self.reviewed / roles.BUILDER))
        with mock.patch.dict(sys.modules, {name: foreign}):
            with self.assertRaisesRegex(ValueError, "already belongs"):
                roles.load_module(name, self.retained / roles.BUILDER)
            self.assertIs(sys.modules[name], foreign)

    def test_same_module_identity_is_reused_without_reexecuting(self):
        name = "_runtime102_test_retained_role"
        try:
            module = roles.load_module(name, self.retained / roles.BUILDER)
            self.assertEqual(module.RETAINED_CODE, 17)
            module.RETAINED_CODE = 23
            self.assertIs(roles.load_module(name, self.retained / roles.BUILDER), module)
            self.assertEqual(module.RETAINED_CODE, 23)
        finally:
            sys.modules.pop(name, None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
