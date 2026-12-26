#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Negative teardown-reader controls. Synthetic rows add no guest executions."""
from __future__ import annotations
import copy
from pathlib import Path
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import x86_owner_terminal_teardown_evidence_v3 as e
import x86_owner_terminal_teardown_source_v3 as source
from test_x86_owner_terminal_release_evidence_v2 import integrated_fixture
from test_x86_owner_current_frame_guest_evidence import render


def fixture():
    rows, points, symbols, final, layout = integrated_fixture()
    extra = set(e.NEW_SYMBOLS) | e.NEW_BODY_POINTS | {"detach-quiet-return-%d" % i for i in (1, 2, 3)}
    points.update({name: 0x140000 + i * 32 for i, name in enumerate(sorted(extra))})
    symbols.update(idt=symbols["pml4"] + 16384, hia_irq_entry=points["irq-enter"],
        frame_ud_handler=0x102000, irq_dispatch=0x103000,
        owner_terminal_failure=points["terminal-failure"])
    layout["wrappers"].update(quiesce=dict(frame_bytes=0x50, body_frame_bytes=0x200),
                               detach=dict(frame_bytes=0xb0, body_frame_bytes=0x1000))
    layout["detach_quiet_calls"] = [dict(return_address=points["detach-quiet-return-%d" % i]) for i in (1, 2, 3)]
    at = [i for i, r in enumerate(rows) if r.get("name") == "select-return"][-1] + 1
    original = rows[at - 1]["cpu"]
    current, chosen = symbols["task1_stack_top"] - 160, symbols["task0_stack_top"] - 160
    callback_top = current - 32
    new = []
    def add(target, name, cpu, **changes):
        target.append(dict(kind="trace", name=name, cpu=dict(cpu, rip=points[name], **changes)))
    for count, result in ((628551, 1), (628550, 0)):
        base = dict(original, rdi=count, r12=0xfee00000, r13=chosen, rbp=current, rfl=2)
        add(new, "quiesce-enter", base, rsp=callback_top - 8)
        private = dict(base, rbp=callback_top - 16)
        add(new, "quiesce-body-enter", private, rsp=callback_top - 0x50 - 24)
        back = dict(base, rax=result)
        add(new, "quiesce-refuse-return" if result else "quiesce-return", back, rsp=callback_top)
    rows[at:at] = new
    at = next(i for i, r in enumerate(rows) if r.get("name") == "terminal-control") + 1
    original = rows[at - 1]["cpu"]
    top = symbols["owner_terminal_control_stack_top"]
    new, inner = [], top - 0xb0 - 0x1000 - 32
    for result, quiet_count in ((1, 1), (0, 3)):
        base = dict(original, rdi=symbols["owner_registration"], rsi=symbols["hia_irq_entry"],
            rdx=symbols["frame_ud_handler"], rcx=symbols["irq_dispatch"] + result,
            r8=symbols["owner_terminal_failure"])
        add(new, "detach-enter", base, rsp=top - 8)
        private = dict(base, rbp=top - 16)
        add(new, "detach-body-enter", private, rsp=top - 0xb0 - 24)
        for i in range(quiet_count):
            nested = dict(base, rbp=top - 0xb0 - 32, rax=0)
            add(new, "quiet-body-enter", nested, rsp=inner - 8)
            add(new, "detach-quiet-return-%d" % (i + 1), nested, rsp=inner)
        back = dict(base, rax=result)
        add(new, "detach-refuse-return" if result else "detach-return", back, rsp=top)
    rows[at:at] = new
    for row in rows:
        row["cpu"]["qemu_lazy_flags"] = "IDT=     %016x 00000fff\nCCS=0000000000000000 CCD=0000000000000000 CCO=EFLAGS" % symbols["idt"]
    return rows, points, symbols, final, layout


class TeardownReaderControls(unittest.TestCase):
    def setUp(self):
        self.rows, self.points, self.symbols, self.final, self.layout = fixture()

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

    def test_complete_chain_keeps_both_frozen_readers(self):
        result = self.observe()
        self.assertEqual(result["irq"]["actual_hardware_irqs"], 8)
        self.assertEqual(result["actual_integrated_release_calls"], 3)
        self.assertEqual(result["actual_native_source_quiesces"], 1)
        self.assertEqual(result["actual_native_route_detachments"], 1)
        self.assertEqual(result["actual_detach_native_quiet_calls"], 4)
        self.assertEqual(result["actual_native_quiet_body_calls"], 9)
        self.assertEqual(len(result["native_teardown_transactions"]), 4)
        self.assertFalse(result["physical_reclamation_claimed"])

    def test_quiesce_is_only_before_eighth_original_eoi(self):
        rows = copy.deepcopy(self.rows)
        at = next(i for i, r in enumerate(rows) if r.get("name") == "quiesce-enter")
        moved = rows[at:at + 6]
        del rows[at:at + 6]
        rows[at + 2:at + 2] = moved
        self.reject(rows, "eighth pre-EOI")

    def test_source_arguments_and_results_are_full_width(self):
        self.reject(self.changed("quiesce-enter", "rdi", (1 << 32) + 628550, 1), "full-width range")
        self.reject(self.changed("quiesce-enter", "rdi", 628552), "full-width arguments")
        self.reject(self.changed("quiesce-refuse-return", "rax", 0), "full-width arguments")
        self.reject(self.changed("quiesce-return", "rax", 1 << 32), "full-width arguments")

    def test_source_preserves_callback_and_original_stack(self):
        self.reject(self.changed("quiesce-return", "r13", 0), "preserved GPRs")
        self.reject(self.changed("quiesce-enter", "r12", 0), "preserved GPRs")
        self.reject(self.changed("quiesce-body-enter", "rsp", self.symbols["owner_terminal_control_stack_top"]),
                    "wrapper/private stack geometry")

    def test_detach_arguments_and_results_are_full_width(self):
        self.reject(self.changed("detach-enter", "rcx", self.symbols["irq_dispatch"]), "full-width route arguments")
        self.reject(self.changed("detach-enter", "r8", 1 << 40, 1), "full-width route arguments")
        self.reject(self.changed("detach-return", "rax", 1 << 32), "full-width result")

    def test_detach_requires_all_native_quiet_admissions(self):
        self.reject(self.changed("detach-quiet-return-3", "rax", 5), "quiet-call stack or admission")
        rows = copy.deepcopy(self.rows)
        rows.remove(next(r for r in rows if r.get("name") == "detach-quiet-return-2"))
        self.reject(rows, "boundary chain")

    def test_loaded_idtr_is_observed_for_every_native_detach_boundary(self):
        self.reject(self.changed("detach-body-enter", "qemu_lazy_flags", "IDT=     0000000000000000 00000fff\n"),
                    "loaded-IDTR premise")
        self.reject(self.changed("detach-return", "qemu_lazy_flags", "IDT=     %016x 00000000\n" % self.symbols["idt"]),
                    "loaded-IDTR premise")

    def test_detach_preserves_control_stack_and_nonvolatile_gprs(self):
        self.reject(self.changed("detach-return", "r15", 0), "preserved GPRs")
        self.reject(self.changed("detach-body-enter", "rsp", self.symbols["task0_stack_top"]), "control stack")
        self.reject(self.changed("detach-quiet-return-1", "rbp", 0), "quiet-call stack or admission")

    def test_if_and_control_registers_remain_checked_inside_new_native_calls(self):
        self.reject(self.changed("quiesce-body-enter", "rfl", 0x202), "live IF/DF")
        self.reject(self.changed("detach-body-enter", "cr4", 0x30), "paging/control state")

    def test_duplicate_native_action_cannot_be_partitioned_away(self):
        rows = copy.deepcopy(self.rows)
        rows.append(copy.deepcopy(next(r for r in rows if r.get("name") == "quiesce-enter")))
        self.reject(rows, "call count")

    def test_identical_stopped_entry_retries_receive_no_execution_credit(self):
        rows = copy.deepcopy(self.rows)
        for name in ("quiesce-enter", "detach-enter"):
            at = next(i for i, row in enumerate(rows) if row.get("name") == name)
            stopped = copy.deepcopy(rows[at])
            stopped["stopped_before"] = True
            rows.insert(at, stopped)
        observed = self.observe(rows)
        self.assertEqual(len(observed["teardown_unexecuted_notifications"]), 2)
        self.assertEqual(observed["actual_native_source_quiesce_calls"], 2)
        self.assertEqual(observed["actual_native_route_detach_calls"], 2)

    def test_source_inverse_keeps_complete_qualified_v2(self):
        result = source.check(ROOT)
        self.assertTrue(result["complete_parent_inverse"])
        self.assertEqual(len(result["edits"]), 2)
        self.assertEqual(result["subject_executions"], 0)
        for edit in result["edits"]:
            self.assertNotIn("outb", edit["after"])
            self.assertNotIn("movl $0x10051", edit["after"])
        with self.assertRaisesRegex(ValueError, "Qualified v2"):
            source.derive((ROOT / source.PARENT).read_bytes() + b"\n")


class TeardownPhysicalControls(unittest.TestCase):
    def context(self, stopped=False):
        return [2, 0xfee00900, 0, 0x1ff, 0,
                0x10051 if stopped else 0x20051, 0 if stopped else 628550,
                0 if stopped else 600000, 0, 0, 0x20000, 0, 0, 0, 0, 0] + [0] * 8 + [255, 255]

    def test_all_isr_irr_bits_are_checked_before_and_after_source_quiesce(self):
        for stopped in (False, True):
            words = self.context(stopped)
            self.assertEqual(e.irq_context(words, 628550, stopped)["isr"][2], 0x20000)
            for bank in range(16):
                for bit in range(32):
                    changed = words.copy()
                    changed[8 + bank] ^= 1 << bit
                    with self.assertRaisesRegex(ValueError, "only ISR81"):
                        e.irq_context(changed, 628550, stopped)

    def test_source_device_guards_are_not_just_status_words(self):
        for at, value in ((0, 0x202), (1, 0xfee00d00), (2, 1), (3, 0xff), (4, 1),
                          (5, 0x10051), (6, 628551), (7, 0), (24, 0), (25, 0)):
            words = self.context()
            words[at] = value
            with self.assertRaises(ValueError):
                e.irq_context(words, 628550, False)

    def test_full_original_and_detached_tables_are_bound(self):
        symbols = dict(frame_ud_handler=0x101000, hia_irq_entry=0x102000, owner_terminal_failure=0x103000)
        before = bytearray(4096)
        before[6 * 16:7 * 16] = e.gate(symbols["frame_ud_handler"])
        before[81 * 16:82 * 16] = e.gate(symbols["hia_irq_entry"])
        detached = e.gate(symbols["owner_terminal_failure"]) * 256
        self.assertEqual(e.route_tables(bytes(before), bytes(before), detached, symbols)["redirected_gates"], 256)
        for index in range(256):
            for high in (False, True):
                at = index * 16 + (8 if high else 0)
                mutated = bytearray(detached)
                mutated[at] ^= 1
                with self.assertRaisesRegex(ValueError, "every complete IDT"):
                    e.route_tables(bytes(before), bytes(before), bytes(mutated), symbols)
                mutated = before.copy()
                mutated[at] ^= 1
                with self.assertRaisesRegex(ValueError, "refusal changed original full IDT"):
                    e.route_tables(bytes(before), bytes(mutated), detached, symbols)


if __name__ == "__main__":
    unittest.main()
