#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Adversarial retained-reader controls; synthetic records earn no guest credit."""
from __future__ import annotations
import copy
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import x86_owner_terminal_build as build
import x86_owner_terminal_evidence as evidence
import x86_owner_terminal_source as source
from test_x86_owner_current_frame_guest_evidence import fixture, render


def terminal_fixture():
    rows, points, symbols, final = fixture(8)
    symbols.update(owner_terminal_control_stack_top=0x1d0000, owner_terminal_halt=0x131000)
    points.update({name: 0x130000 + index * 0x20 for index, name in enumerate(evidence.TERMINAL_SYMBOLS)})
    sequence = ["terminal-task0", "terminal-switch", "terminal-control", "quiet-enter",
        "quiet-before-return", "acquire-enter", "release-return", "acquire-enter", "stale-return",
        "quiet-enter", "quiet-after-return", "terminal-done"]
    for i, name in enumerate(sequence):
        cpu = dict(final, rip=points[name], rfl=0x202 if i == 0 else 2)
        if i >= 2:
            cpu["rsp"] = symbols["owner_terminal_control_stack_top"] - (8 if name in ("quiet-enter", "acquire-enter") else 0)
        if name == "acquire-enter":
            cpu.update(rdi=symbols["owner_registration"], rsi=3, rdx=1)
        if name in ("quiet-before-return", "quiet-after-return", "stale-return"):
            cpu["rax"] = 0
        if name == "release-return":
            cpu["rax"] = 4
        rows.append(dict(kind="trace", name=name, cpu=cpu))
    final = dict(final, rsp=symbols["owner_terminal_control_stack_top"],
                 rip=symbols["owner_terminal_halt"] + 1, rfl=2, hlt=1)
    return rows, points, symbols, final


class TerminalReaderControls(unittest.TestCase):
    def setUp(self):
        self.rows, self.points, self.symbols, self.final = terminal_fixture()

    def observe(self, rows=None):
        return evidence.execution(render(self.rows if rows is None else rows).encode(),
                                  self.points, self.symbols, self.final)

    def mutate(self, name, field, value, occurrence=0):
        rows = copy.deepcopy(self.rows)
        matches = [r for r in rows if r.get("name") == name]
        matches[occurrence]["cpu"][field] = value
        return rows

    def reject(self, rows, message):
        with self.assertRaisesRegex(ValueError, message):
            self.observe(rows)

    def test_valid_synthetic_trace_keeps_previous_irq_reader(self):
        result = self.observe()
        self.assertEqual(result["actual_hardware_irqs"], 8)
        self.assertEqual(result["irq"]["handoffs_confirmed_by_subsequent_actual_irq"], 7)
        self.assertTrue(result["final_handoff_confirmed_by_actual_task_entry"])
        self.assertEqual(result["actual_native_terminal_releases"], 1)
        self.assertFalse(result["physical_reclamation_claimed"])

    def test_old_irq_controls_remain_active(self):
        self.reject(self.mutate("select-enter", "rsi", 1 << 32), "full generation")
        self.reject(self.mutate("eoi-return", "rax", 11), "timer EOI")

    def test_origin_requires_selected_iret_gprs_and_stack(self):
        self.reject(self.mutate("terminal-task0", "r15", 0), "complete selected GPRs")
        self.reject(self.mutate("terminal-task0", "rsp", self.symbols["task1_stack_top"]), "selected task0")
        self.reject(self.mutate("terminal-switch", "rsp", self.symbols["owner_terminal_control_stack_top"]), "selected task0")

    def test_task_entry_requires_if_then_control_requires_cli(self):
        self.reject(self.mutate("terminal-task0", "rfl", 2), "live IF/DF")
        for name in ("terminal-switch", "terminal-control", "quiet-enter", "release-return", "terminal-done"):
            with self.subTest(name=name):
                self.reject(self.mutate(name, "rfl", 0x202), "live IF/DF")

    def test_calls_require_separate_control_stack(self):
        for name in ("terminal-control", "quiet-enter", "release-return", "stale-return"):
            with self.subTest(name=name):
                self.reject(self.mutate(name, "rsp", self.symbols["task0_stack_top"]), "control stack")

    def test_native_release_arguments_are_full_width(self):
        for field, value in (("rdi", self.symbols["task0_frame"]), ("rsi", (1 << 32) + 3), ("rdx", 0)):
            with self.subTest(field=field):
                self.reject(self.mutate("acquire-enter", field, value, 1), "token or operation")

    def test_native_results_are_full_width(self):
        for name, value in (("release-return", (1 << 32) + 4), ("release-return", 0),
                            ("stale-return", 4), ("stale-return", 1 << 32)):
            with self.subTest(name=name, value=value):
                self.reject(self.mutate(name, "rax", value), "Full-width terminal lease return")
        for name in ("quiet-before-return", "quiet-after-return"):
            for value in (1, 1 << 32):
                self.reject(self.mutate(name, "rax", value), "quiet predicate refused")

    def test_native_calls_preserve_nonvolatile_gprs(self):
        for name in ("quiet-before-return", "release-return", "stale-return", "quiet-after-return"):
            self.reject(self.mutate(name, "r12", 99), "callee-preserved")

    def test_no_interrupt_or_exception_after_handoff(self):
        rows = copy.deepcopy(self.rows)
        event = next(copy.deepcopy(r) for r in rows if r["kind"] == "hardware")
        rows.insert(-1, event)
        self.reject(rows, "interrupt/exception arrived")

    def test_missing_duplicate_and_wrong_task_boundaries_fail(self):
        index = next(i for i, r in enumerate(self.rows) if r.get("name") == "terminal-control")
        rows = copy.deepcopy(self.rows)
        del rows[index]
        self.reject(rows, "boundary sequence")
        rows = copy.deepcopy(self.rows)
        rows.insert(index, copy.deepcopy(rows[index]))
        self.reject(rows, "boundary sequence")
        self.reject(self.mutate("terminal-task0", "rip", self.points["terminal-task1"]), "boundary sequence")

    def test_stopped_before_execution_requires_identical_retry(self):
        rows = copy.deepcopy(self.rows)
        index = next(i for i, r in enumerate(rows) if r.get("name") == "quiet-enter")
        retry = copy.deepcopy(rows[index])
        rows[index]["stopped_before"] = True
        rows.insert(index + 1, retry)
        self.assertEqual(len(self.observe(rows)["unexecuted_terminal_notifications"]), 1)
        rows[index + 1]["cpu"]["r15"] += 1
        self.reject(rows, "identical architectural state")

    def test_trace_point_inventory_is_exact(self):
        points = dict(self.points)
        del points["terminal-failure"]
        with self.assertRaisesRegex(ValueError, "inventory"):
            evidence.filter_spec(points)
        points = dict(self.points, **{"terminal-failure": self.points["terminal-control"]})
        with self.assertRaisesRegex(ValueError, "overlap"):
            evidence.filter_spec(points)

    def icount_raw(self):
        row = next(copy.deepcopy(r) for r in self.rows if r.get("name") == "eoi-enter")
        original = render([row])
        row["stopped_before"] = True
        stopped = render([row]).replace("ff020200", "ff022200")
        retry = original.replace("0x12340000", "0x56780000").replace("ff020200", "ff022208")
        raw = render(self.rows).replace(original, stopped + retry, 1)
        expected = render(self.rows).replace(original, retry, 1)
        return raw, stopped, retry, expected

    def test_icount_retry_drops_only_bound_zero_credit_notice(self):
        raw, stopped, retry, expected = self.icount_raw()
        observed, receipt = evidence.icount_retries(raw, self.points)
        self.assertEqual(observed, expected)
        self.assertEqual(len(receipt), 1)
        self.assertEqual(receipt[0]["execution_credit"], 0)
        self.assertEqual(raw[receipt[0]["raw_start"]:receipt[0]["raw_end"]], stopped)
        result = evidence.execution(raw.encode(), self.points, self.symbols, self.final)
        self.assertEqual(result["actual_hardware_irqs"], 8)
        self.assertEqual(result["unexecuted_icount_notifications"], receipt)

    def test_icount_retry_refuses_cpu_rip_context_and_register_changes(self):
        raw, stopped, retry, expected = self.icount_raw()
        variants = [retry.replace("Trace 0:", "Trace 1:"),
                    retry.replace("/0000c090/", "/0000c0b0/"),
                    retry.replace("[%s/" % "00000000", "[00000001/"),
                    retry.replace("R15=%016x" % self.rows[0]["cpu"]["r15"], "R15=0000000000000099"),
                    retry.replace("/%016x/" % self.points["eoi-enter"], "/%016x/" % self.points["select-enter"])]
        for changed in variants:
            self.assertNotEqual(changed, retry)
            with self.subTest(changed=changed[:90]), self.assertRaisesRegex(ValueError, "architectural state"):
                evidence.execution(raw.replace(retry, changed, 1).encode(), self.points, self.symbols, self.final)

    def test_icount_retry_refuses_noncount_flags_and_invalid_count(self):
        raw, stopped, retry, expected = self.icount_raw()
        for flags in ("ff022408", "ff020208", "ff022200", "ff022a08"):
            with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, "smaller instruction count"):
                evidence.execution(raw.replace(retry, retry.replace("ff022208", flags), 1).encode(),
                                   self.points, self.symbols, self.final)

    def test_icount_retry_requires_stop_and_actual_retry_and_all_executed_rows(self):
        raw, stopped, retry, expected = self.icount_raw()
        no_marker = stopped.split("Stopped execution of TB chain", 1)[0]
        for changed in (raw.replace(stopped, no_marker, 1), raw.replace(retry, "", 1)):
            with self.assertRaises(ValueError):
                evidence.execution(changed.encode(), self.points, self.symbols, self.final)
        executed = next(render([r]) for r in self.rows if r.get("name") == "release-return")
        with self.assertRaisesRegex(ValueError, "boundary sequence"):
            evidence.execution(raw.replace(executed, "", 1).encode(), self.points, self.symbols, self.final)


class TerminalContextAndSourceControls(unittest.TestCase):
    def test_context_checks_every_isr_irr_bit(self):
        context = [2, 0xfee00900, 0, 0x1ff, 0, 0x10051, 0, 0] + [0] * 16 + [255, 255]
        self.assertEqual(evidence.quiet_context(context)["pic_masks"], [255, 255])
        for bank in range(8, 24):
            for bit in range(32):
                changed = list(context)
                changed[bank] = 1 << bit
                with self.subTest(bank=bank, bit=bit), self.assertRaisesRegex(ValueError, "ISR or IRR"):
                    evidence.quiet_context(changed)

    def test_context_refuses_each_other_bad_hardware_field(self):
        context = [2, 0xfee00900, 0, 0x1ff, 0, 0x10051, 0, 0] + [0] * 16 + [255, 255]
        for index, value in ((0, 0x202), (0, 0), (1, 0xfee00d00), (2, 1), (3, 0xff),
                             (4, 1), (5, 0x51), (5, 0x30051), (6, 1), (7, 1), (24, 254), (25, 254)):
            changed = list(context)
            changed[index] = value
            with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                evidence.quiet_context(changed)
        for value in (True, -1, 1 << 64, "0"):
            changed = list(context)
            changed[8] = value
            with self.assertRaisesRegex(ValueError, "shape"):
                evidence.quiet_context(changed)

    def test_complete_parent_inverse_and_candidate_binding(self):
        report = source.check(ROOT)
        self.assertTrue(report["complete_parent_inverse"])
        self.assertEqual(report["subject_executions"], 0)
        self.assertEqual(report["parent"]["sha256"], source.PARENT_SHA256)
        self.assertEqual(len(report["edits"]), 3)
        with self.assertRaisesRegex(ValueError, "Frozen parent"):
            source.derive((ROOT / source.PARENT).read_bytes() + b"\n", (ROOT / source.FRAGMENT).read_bytes())

    def test_receipt_consumes_only_the_validated_read(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "artifact"
            path.write_bytes(b"qualified")
            row = build.identity(path)
            with patch.object(Path, "read_bytes", side_effect=[b"qualified", b"unchecked"]) as read_bytes:
                self.assertEqual(build.read(row), b"qualified")
                self.assertEqual(read_bytes.call_count, 1)
            path.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "identity changed"):
                build.read(row)


if __name__ == "__main__":
    unittest.main()
