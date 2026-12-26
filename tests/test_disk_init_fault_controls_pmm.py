#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite PMM adapter/chronology controls; synthetic data earns no guest credit."""
from __future__ import annotations
import ast
import contextlib
import copy
import io
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_pmm_support as pmm
import disk_init_fault_controls_matrix_support as roles
import runtime103_qmp_binding as qmp
import test_guest_disk_init_fault_controls_pmm as runner
from test_runtime103_qmp_binding import Session


def built():
    return dict(schema=roles.RUNTIME_SCHEMA, status="BUILT", runtime_qualified=False,
        default_profile_changed=False, full_linux_acceptance="HOLD", native_linked_object_count=102,
        guest_executions=0, privileged_host_calls=0, original101_verifier_completed=True,
        executable={"image": {"path": "/candidate/kernel.elf", "bytes": 17, "sha256": "candidate"}})


def scope_report(names=None):
    rows = []
    for case in pmm.cases(names):
        positive = case["ram_mib"] != 8
        calls = {8: 0, 16: 66, 32: 88, 64: 66, 96: 88}[case["ram_mib"]]
        controls = (54 if case["ram_mib"] in (32, 64) else 53) if positive else 0
        result = dict(actual_syscalls=calls, completed_returns=calls, pmminit_calls=int(positive),
            user_memory_claim_calls=int(positive), kernel_user_page_allocations_executed=6 * int(positive),
            kernel_stack_page_allocations_executed=int(positive), kernel_page_frees_executed=0,
            actual_cpl3_irqs=20 * int(positive), additional_idle_irqs=8 * int(positive),
            modules_intersecting_allocator_window=0, disk_unchanged=True, live_guest_memory_modified=False,
            full_linux_acceptance="HOLD", post_claim_pmm_unchanged_across_resumed_irqs=positive,
            loader_alias_retirement_retained_across_resumed_irqs=positive,
            actual_modules=[{}] if case["ram_mib"] in (32, 64) else [],
            machine=dict(snapshots=[{}] * (2 if positive else 1)), observations=[{}] * (2 if positive else 1),
            observer_controls=[dict(rejected=True, live_guest_modified=False) for _ in range(controls)],
            initial_free_pages={8: 0, 16: 100, 32: 200, 64: 300, 96: 301}[case["ram_mib"]])
        rows.append(dict(case=case, result=result))
    count = sum(row["case"]["ram_mib"] != 8 for row in rows)
    calls = sum(row["result"]["actual_syscalls"] for row in rows)
    return dict(runtime_image=built()["executable"]["image"], full_linux_acceptance="HOLD",
        candidate_native_objects=102, privileged_host_calls=0, original_pmm_body_unchanged=True,
        runtime_qualified=False, default_profile_changed=False, prior_guest_credit_transferred=False,
        historical_reports_rewritten=False, validator_functions_replaced=False, original_consumer_main_executed=False,
        full_runtime_consumer_matrix_qualified=False, physical_reclamation_qualified=False,
        general_memory_management_qualified=False, smp_or_concurrent_allocation_qualified=False, scheduler_qualified=False,
        selected_cases=names, results=rows, full_pmm10_matrix_qualified=len(rows) == 10,
        boots=len(rows), actual_syscalls=calls, completed_returns=calls, saved_snapshots=count * 2 + len(rows) - count,
        native_pmm_initializations=count, native_user_memory_claims=count, actual_user_page_allocations=count * 6,
        actual_stack_page_allocations=count, actual_page_frees=0, early_memory_refusals=len(rows) - count,
        observer_controls=sum(len(row["result"]["observer_controls"]) for row in rows),
        actual_modules=sum(len(row["result"]["actual_modules"]) for row in rows), actual_cpl3_irqs=count * 20,
        additional_idle_irqs=count * 8, actual_modules_intersecting_allocator_window=0)


class ScopeControls(unittest.TestCase):
    def test_complete_matrix_has_independent_counts_and_current_target(self):
        value = scope_report()
        self.assertEqual((value["boots"], value["saved_snapshots"], value["actual_syscalls"], value["completed_returns"],
                          value["observer_controls"]), (10, 18, 616, 616, 428))
        self.assertEqual((value["native_pmm_initializations"], value["native_user_memory_claims"],
                          value["actual_user_page_allocations"], value["actual_stack_page_allocations"],
                          value["actual_page_frees"], value["early_memory_refusals"]), (8, 8, 48, 8, 0, 2))
        self.assertEqual(len(pmm.scope(value, built())), 10)
        current = pmm.workflow_inventory()
        self.assertEqual(current["target_count"], 83)
        self.assertEqual(current["selected_targets"], ["test-disk-init-pmm-runtime"])

    def test_ram_matrix_and_loader_modules_remain_original(self):
        rows = pmm.cases()
        for offset, board in ((0, "pc"), (5, "q35")):
            selected = rows[offset:offset + 5]
            self.assertEqual([row["board"] for row in selected], [board] * 5)
            self.assertEqual([row["ram_mib"] for row in selected], [16, 32, 64, 96, 8])
            self.assertEqual([row["module_bytes"] for row in selected], [0, 1024, 4096, 0, 0])
            self.assertEqual([row["block_size"] for row in selected], [1024, 4096, 1024, 4096, 1024])
            self.assertTrue(all(row["readonly"] is False for row in selected))

    def test_subset_and_reclamation_promotion_refused(self):
        value = scope_report(["pmm-pc-16m"])
        pmm.scope(value, built())
        value["full_pmm10_matrix_qualified"] = True
        with self.assertRaisesRegex(ValueError, "promoted"):
            pmm.scope(value, built())
        for name in ("runtime_qualified", "default_profile_changed", "full_runtime_consumer_matrix_qualified",
                     "physical_reclamation_qualified", "general_memory_management_qualified", "scheduler_qualified",
                     "smp_or_concurrent_allocation_qualified", "prior_guest_credit_transferred"):
            value = scope_report()
            value[name] = True
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "scope"):
                pmm.scope(value, built())

    def test_missing_snapshot_controls_or_owner_counts_refused(self):
        mutations = [lambda v: v["results"][0]["result"]["machine"]["snapshots"].pop(),
                     lambda v: v["results"][1]["result"]["observer_controls"].pop(),
                     lambda v: v["results"][0]["result"].update(kernel_user_page_allocations_executed=5),
                     lambda v: v["results"][0]["result"].update(kernel_page_frees_executed=6),
                     lambda v: v["results"][4]["result"].update(pmminit_calls=1),
                     lambda v: v["results"][0]["result"].update(pmminit_calls=True),
                     lambda v: v["results"][2]["result"].update(initial_free_pages=200),
                     lambda v: v["results"].reverse(), lambda v: v.update(boots=True)]
        for change in mutations:
            value = scope_report()
            change(value)
            with self.subTest(change=change), self.assertRaises(ValueError):
                pmm.scope(value, built())

    def test_case_selection_and_report_options_are_exact(self):
        for names in ([], ["unknown"], ["pmm-pc-16m", "pmm-pc-16m"]):
            with self.assertRaises(ValueError):
                pmm.cases(names)
        for args in (["--runtime-r", "/candidate/report.json"], ["--smoke", "--case", "pmm-pc-16m"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parser().parse_args(args)

    def test_every_original_cross_snapshot_root_is_rechecked(self):
        tree = ast.parse((ROOT / "tests/test_disk_init_pmm_runtime.py").read_text())
        body = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "run_case")
        loops = [node for node in ast.walk(body) if isinstance(node, ast.For) and
                 isinstance(node.target, ast.Tuple) and [n.id for n in node.target.elts] == ["name", "size"]]
        self.assertEqual(len(loops), 1)
        self.assertEqual(pmm.STABLE_ROOTS, ast.literal_eval(loops[0].iter))

    def test_workflow_and_recipe_removal_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            workflow, makefile = Path(folder) / "workflow.yml", Path(folder) / "runtime.mk"
            workflow.write_text(pmm.WORKFLOW.read_text().replace('"test-disk-init-pmm-runtime",', "", 1))
            makefile.write_bytes(pmm.MAKEFILE.read_bytes())
            with self.assertRaisesRegex(ValueError, "target inventory"):
                pmm.workflow_inventory(workflow, makefile)
            workflow.write_bytes(pmm.WORKFLOW.read_bytes())
            makefile.write_text(pmm.MAKEFILE.read_text().replace("tests/test_disk_init_pmm_runtime.py", "tests/wrong.py"))
            with self.assertRaisesRegex(ValueError, "recipe"):
                pmm.workflow_inventory(workflow, makefile)


class QMPChronologyControls(unittest.TestCase):
    COMMAND = "xp /1gx 0x2008"
    SYMBOLS = {"irq_state": 0x2000}

    def tick(self, session, value):
        session.human(self.COMMAND, "0000000000002008: 0x%016x\r\n" % value)

    def fixture(self, positive=True):
        session = Session()
        if positive:
            self.tick(session, 5)
        first = session.snapshot(0)
        self.tick(session, 8 if positive else 0)
        observations = [first]
        snapshots = [dict(ticks=8 if positive else 0, dumps={"image": first["dumps"][0]})]
        if positive:
            session.call("cont", {}, event=True)
            self.tick(session, 16)
            second = session.snapshot(1)
            self.tick(session, 16)
            observations.append(second)
            snapshots.append(dict(ticks=16, dumps={"image": second["dumps"][0]}))
        session.finish()
        machine = dict(snapshots=snapshots)
        if positive:
            machine["idle_detection_ticks"] = 5
        return session, machine, observations

    def test_two_paused_epochs_bind_each_post_dump_tick(self):
        session, machine, observations = self.fixture()
        journal = session.parsed()
        binding = qmp.bind_observations(journal, observations, allowed_physical_reads=[self.COMMAND])
        self.assertEqual(binding["bound_physical_dump_commands"], 2)
        self.assertEqual(pmm.tick_chronology(journal, machine, self.SYMBOLS, qmp, True),
                         dict(stopped_tick_reads_bound=2, idle_detection_bound=True))

    def test_changed_stopped_tick_or_idle_origin_refused(self):
        for change in (lambda m: m["snapshots"][0].update(ticks=9),
                       lambda m: m["snapshots"][1].update(ticks=17),
                       lambda m: m["snapshots"][0].update(ticks=True),
                       lambda m: m.update(idle_detection_ticks=6),
                       lambda m: m.update(idle_detection_ticks=True)):
            session, machine, _ = self.fixture()
            change(machine)
            with self.subTest(change=change), self.assertRaises(ValueError):
                pmm.tick_chronology(session.parsed(), machine, self.SYMBOLS, qmp, True)

    def test_missing_duplicate_or_early_stopped_read_refused(self):
        for change in ("missing", "duplicate", "before-dump", "wrong-epoch"):
            session, machine, _ = self.fixture()
            journal = session.parsed()
            reads = [row for row in journal["transactions"] if row["paused_epoch"] is not None and
                     row["request"].get("arguments", {}).get("command-line") == self.COMMAND]
            self.assertEqual(len(reads), 2)
            if change == "missing":
                journal["transactions"].remove(reads[0])
            elif change == "duplicate":
                journal["transactions"].append(copy.deepcopy(reads[0]))
            elif change == "before-dump":
                reads[0]["request_ns"] = 0
            else:
                reads[0]["paused_epoch"] = reads[1]["paused_epoch"]
            with self.subTest(change=change), self.assertRaises(ValueError):
                pmm.tick_chronology(journal, machine, self.SYMBOLS, qmp, True)

    def test_short_resume_interval_refused_even_with_matching_reply(self):
        session, machine, _ = self.fixture()
        journal = session.parsed()
        second = [row for row in journal["transactions"] if row["paused_epoch"] is not None and
                  row["request"].get("arguments", {}).get("command-line") == self.COMMAND][-1]
        second["response"] = "0000000000002008: 0x000000000000000f\r\n"
        machine["snapshots"][1]["ticks"] = 15
        with self.assertRaisesRegex(ValueError, "resumed interval"):
            pmm.tick_chronology(journal, machine, self.SYMBOLS, qmp, True)

    def test_low_memory_has_no_timer_or_resume_credit(self):
        session, machine, observations = self.fixture(False)
        journal = session.parsed()
        qmp.bind_observations(journal, observations, allowed_physical_reads=[self.COMMAND])
        self.assertEqual(pmm.tick_chronology(journal, machine, self.SYMBOLS, qmp, False),
                         dict(stopped_tick_reads_bound=1, idle_detection_bound=False))
        for change in (lambda m: m.update(idle_detection_ticks=0),
                       lambda m: m["snapshots"][0].update(ticks=1)):
            value = copy.deepcopy(machine)
            change(value)
            with self.subTest(change=change), self.assertRaises(ValueError):
                pmm.tick_chronology(journal, value, self.SYMBOLS, qmp, False)
        positive, value, _ = self.fixture()
        with self.assertRaisesRegex(ValueError, "timer credit"):
            pmm.tick_chronology(positive.parsed(), value, self.SYMBOLS, qmp, False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
