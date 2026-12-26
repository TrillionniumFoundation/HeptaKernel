#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Integrated reader negatives. Synthetic traces add zero guest executions."""
from __future__ import annotations
import copy
from pathlib import Path
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import x86_owner_terminal_release_evidence_v2 as e
import x86_owner_terminal_release_source_v2 as source
from test_x86_owner_current_frame_guest_evidence import fixture, render


def integrated_fixture():
    rows, points, symbols, final = fixture(8)
    symbols.update(owner_terminal_control_stack=0x1c0000, owner_terminal_control_stack_top=0x1d0000,
                   owner_terminal_halt=0x131100)
    points.update({n: 0x130000 + i * 0x20 for i, n in enumerate(sorted(set(e.TERMINAL_SYMBOLS) | e.INTERNAL_POINTS))})
    layout = dict(wrappers={"lease": {"frame_bytes": 0x60}, "quiet": {"frame_bytes": 0x40},
                            "release": {"frame_bytes": 0x50, "body_frame_bytes": 0x100}})
    at = next(i for i, r in enumerate(rows) if r.get("name") == "acquire-enter")
    old = rows[at]["cpu"]
    rows.insert(at + 1, dict(kind="trace", name="lease-body-enter",
        cpu=dict(old, rip=points["lease-body-enter"], rsp=old["rsp"] - 0x70, rbp=old["rsp"] - 8)))
    top = symbols["owner_terminal_control_stack_top"]
    def add(name, **changes):
        cpu = dict(final, rip=points[name], rsp=top, rfl=2)
        cpu.update(changes)
        rows.append(dict(kind="trace", name=name, cpu=cpu))
    add("terminal-task0", rsp=symbols["task0_stack_top"], rfl=0x202)
    add("terminal-switch", rsp=symbols["task0_stack_top"])
    add("terminal-control")
    add("quiet-enter", rsp=top - 8)
    add("quiet-body-enter", rsp=top - 0x40 - 24, rbp=top - 16)
    add("quiet-before-return", rax=0)
    inner = top - 0x50 - 0x100 - 32
    for stem, quiet_status, result in (("dirty", 5, 0), ("release", 0, 4), ("stale", 0, 0)):
        add("release-enter", rsp=top - 8, rdi=symbols["owner_registration"], rsi=3)
        add("release-body-enter", rsp=top - 0x50 - 24, rbp=top - 16)
        add("quiet-body-enter", rsp=inner - 8, rbp=top - 0x50 - 32)
        add("release-quiet-return", rsp=inner, rbp=top - 0x50 - 32, rax=quiet_status)
        if stem != "dirty":
            add("lease-body-enter", rsp=inner - 8, rbp=top - 0x50 - 32)
            add("release-step-return", rsp=inner, rbp=top - 0x50 - 32, rax=result)
        add(stem + "-return", rax=result)
    add("quiet-enter", rsp=top - 8)
    add("quiet-body-enter", rsp=top - 0x40 - 24, rbp=top - 16)
    add("quiet-after-return", rax=0)
    add("terminal-done")
    final = dict(final, rsp=top, rip=symbols["owner_terminal_halt"] + 1, rfl=2, hlt=1)
    return rows, points, symbols, final, layout


class IntegratedReaderControls(unittest.TestCase):
    def setUp(self):
        self.rows, self.points, self.symbols, self.final, self.layout = integrated_fixture()

    def observe(self, rows=None):
        return e.execution(render(self.rows if rows is None else rows).encode(),
                           self.points, self.symbols, self.final, self.layout)

    def changed(self, name, field, value, occurrence=0):
        rows = copy.deepcopy(self.rows)
        [r for r in rows if r.get("name") == name][occurrence]["cpu"][field] = value
        return rows

    def reject(self, rows, message):
        with self.assertRaisesRegex(ValueError, message):
            self.observe(rows)

    def test_complete_chain_keeps_original_irq_reader_and_counts_refusals(self):
        result = self.observe()
        self.assertEqual(result["irq"]["actual_hardware_irqs"], 8)
        self.assertEqual(result["actual_integrated_release_calls"], 3)
        self.assertEqual(result["actual_native_quiet_body_calls"], 5)
        self.assertEqual([r["internal_f21_calls"] for r in result["outcomes"]], [0, 1, 1])
        self.assertFalse(result["physical_reclamation_claimed"])

    def test_first_private_lease_must_belong_to_original_acquire(self):
        rows = copy.deepcopy(self.rows)
        at = next(i for i, r in enumerate(rows) if r.get("name") == "lease-body-enter")
        rows[at], rows[at + 1] = rows[at + 1], rows[at]
        self.reject(rows, "not bound to acquisition")
        self.reject(self.changed("lease-body-enter", "rsp", 0x1d0000), "Initial private lease stack")

    def test_dirty_quiet_result_is_real_refusal(self):
        for value in (0, (1 << 32) + 5, 9):
            self.reject(self.changed("release-quiet-return", "rax", value), "native quiet result")

    def test_no_lease_body_can_execute_on_dirty_path(self):
        rows = copy.deepcopy(self.rows)
        at = next(i for i, r in enumerate(rows) if r.get("name") == "dirty-return")
        lease = [r for r in rows if r.get("name") == "lease-body-enter"][1]
        rows.insert(at, copy.deepcopy(lease))
        self.reject(rows, "boundary chain")

    def test_native_export_arguments_are_full_width(self):
        self.reject(self.changed("release-enter", "rsi", (1 << 32) + 3), "full-width registration/token")
        self.reject(self.changed("release-enter", "rdi", self.symbols["task0_frame"], 1), "full-width registration/token")

    def test_dirty_and_stale_export_results_must_be_zero(self):
        for name in ("dirty-return", "stale-return"):
            for value in (4, 1 << 32):
                self.reject(self.changed(name, "rax", value), "full-width export result")

    def test_internal_f21_return_is_full_width(self):
        self.reject(self.changed("release-step-return", "rax", (1 << 32) + 4), "native f21 call/return")
        self.reject(self.changed("release-step-return", "rax", 4, 1), "native f21 call/return")

    def test_private_calls_stay_inside_exact_control_frames(self):
        self.reject(self.changed("release-body-enter", "rsp", self.symbols["owner_terminal_control_stack_top"]), "nested call geometry")
        self.reject(self.changed("release-quiet-return", "rbp", 0), "nested call geometry")
        self.reject(self.changed("lease-body-enter", "rsp", self.symbols["task0_stack_top"], 1), "admitted stack")

    def test_if_and_control_register_checks_cover_private_calls(self):
        self.reject(self.changed("release-quiet-return", "rfl", 0x202), "live IF/DF")
        self.reject(self.changed("release-body-enter", "cr4", 0x30), "paging/control state")

    def test_export_preserves_nonvolatile_registers(self):
        self.reject(self.changed("dirty-return", "r15", 0), "preserved GPRs")
        self.reject(self.changed("release-return", "rbx", 0), "preserved GPRs")

    def test_missing_quiet_body_or_stale_f21_body_is_refused(self):
        for name, occurrence in (("quiet-body-enter", 1), ("lease-body-enter", 2)):
            rows = copy.deepcopy(self.rows)
            chosen = [r for r in rows if r.get("name") == name][occurrence]
            rows.remove(chosen)
            self.reject(rows, "boundary chain")

    def test_source_inverse_preserves_entire_qualified_v1(self):
        report = source.check(ROOT)
        self.assertTrue(report["complete_parent_inverse"])
        self.assertEqual(report["subject_executions"], 0)
        self.assertEqual(len(report["edits"]), 3)
        with self.assertRaisesRegex(ValueError, "Qualified v1"):
            source.derive((ROOT / source.PARENT).read_bytes() + b"\n")


if __name__ == "__main__":
    unittest.main()
