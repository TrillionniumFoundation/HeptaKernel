#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native SIDT reader negatives. Synthetic rows add zero guest executions."""
from __future__ import annotations
import copy
from pathlib import Path
import struct
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import x86_owner_terminal_teardown_evidence_v4 as e
import x86_owner_terminal_teardown_source_v4 as source
from test_x86_owner_terminal_teardown_evidence_v3 import fixture as previous_fixture
from test_x86_owner_current_frame_guest_evidence import render


def fixture():
    rows, points, symbols, final, layout = previous_fixture()
    extra = e.IDTR_POINTS | {"alias-return", "idtr-bad-return", "detach-enter"}
    points.update({name: 0x150000 + i * 32 for i, name in enumerate(sorted(extra))})
    symbols["owner_terminal_v4_idtr_scratch"] = symbols["pml4"] + 211296
    layout["wrappers"]["detach_v3"] = layout["wrappers"]["detach"]
    layout["wrappers"]["detach"] = dict(frame_bytes=160, body_frame_bytes=1008)
    layout["idtr"] = dict(probe_frame_bytes=1936)
    first = next(i for i, row in enumerate(rows) if row.get("name") == "detach-enter")
    last = next(i for i, row in enumerate(rows) if i > first and row.get("name") == "quiet-enter")
    original = rows[first]["cpu"]
    top, scratch = symbols["owner_terminal_control_stack_top"], symbols["owner_terminal_v4_idtr_scratch"]
    inner, fp = top - 160 - 1008 - 32, top - 160 - 32
    old_inner = inner - layout["wrappers"]["detach_v3"]["body_frame_bytes"] - 16
    new = []
    for case in ("alias", "idtr", "callback", "healthy"):
        limit = 4094 if case == "idtr" else 4095
        public = 0 if case == "healthy" else 1
        base = dict(original, rdi=symbols["owner_registration"], rsi=symbols["hia_irq_entry"],
            rdx=symbols["frame_ud_handler"], rcx=symbols["irq_dispatch"] + (case == "callback"),
            r8=symbols["owner_terminal_failure"], r9=symbols["idt"] if case == "alias" else scratch,
            qemu_lazy_flags="IDT=     %016x %08x\nCCS=0000000000000000 CCD=0000000000000000 CCO=EFLAGS" %
                            (symbols["idt"], limit))
        def add(name, **changes):
            cpu = dict(base, rip=points[name], rsp=top, rfl=2)
            cpu.update(changes)
            new.append(dict(kind="trace", name=name, cpu=cpu))
        def probe(phase, status, store=True):
            add("idtr-probe-body-enter", rsp=inner - 8, rbp=fp, rdi=inner, rsi=inner + 512)
            if store:
                add("idtr-store", rsp=inner - 1936 - 16, rbp=inner - 16, rdx=scratch)
            add("idtr-" + phase + "-return", rsp=inner, rbp=fp, rax=status)
        add("detach-enter", rsp=top - 8)
        add("idtr-detach-body-enter", rsp=top - 160 - 24, rbp=top - 16,
            rdi=top - 160 - 16, rsi=top - 80)
        probe("pre", 1 if case == "alias" else 2 if case == "idtr" else 0, case != "alias")
        if case in ("callback", "healthy"):
            add("detach-body-enter", rsp=inner - 8, rbp=fp, rdi=inner, rsi=inner + 512)
            for i in range(1 if case == "callback" else 3):
                add("quiet-body-enter", rsp=old_inner - 8, rbp=inner - 16, rdi=old_inner, rsi=old_inner + 512)
                add("detach-quiet-return-%d" % (i + 1), rsp=old_inner, rbp=inner - 16, rax=0)
            add("idtr-v3-return", rsp=inner, rbp=fp, rax=public)
        if case == "healthy":
            probe("post", 0)
        add({"alias": "alias-return", "idtr": "idtr-bad-return", "callback": "detach-refuse-return",
             "healthy": "detach-return"}[case], rax=public)
    rows[first:last] = new
    return rows, points, symbols, final, layout


class NativeIdtrReaderControls(unittest.TestCase):
    def setUp(self):
        self.rows, self.points, self.symbols, self.final, self.layout = fixture()

    def observe(self, rows=None):
        return e.execution(render(self.rows if rows is None else rows).encode(),
                           self.points, self.symbols, self.final, self.layout)

    def changed(self, name, field, value, occurrence=0):
        rows = copy.deepcopy(self.rows)
        [row for row in rows if row.get("name") == name][occurrence]["cpu"][field] = value
        return rows

    def reject(self, rows, message):
        with self.assertRaisesRegex(ValueError, message):
            self.observe(rows)

    def test_complete_native_idtr_chain_retains_all_original_irq_and_release_checks(self):
        result = self.observe()
        self.assertEqual(result["irq"]["actual_hardware_irqs"], 8)
        self.assertEqual(result["actual_native_sidt_stores"], 4)
        self.assertEqual(result["actual_native_idtr_admission_calls"], 5)
        self.assertEqual(result["actual_idtr_guarded_exports"], 4)
        self.assertEqual(result["actual_native_quiet_body_calls"], 9)
        self.assertFalse(result["loaded_idtr_is_explicit_caller_premise"])
        self.assertFalse(result["physical_reclamation_claimed"])

    def test_all_six_public_arguments_are_full_width(self):
        self.reject(self.changed("detach-enter", "r9", self.symbols["idt"] + (1 << 32)), "six full-width")
        self.reject(self.changed("detach-enter", "r9", self.symbols["idt"], 1), "six full-width")
        self.reject(self.changed("detach-enter", "rcx", self.symbols["irq_dispatch"], 2), "six full-width")

    def test_actual_idtr_base_and_case_limit_are_checked(self):
        for base, limit in ((self.symbols["idt"] + (1 << 32), 4094), (self.symbols["idt"], 4095)):
            value = "IDT=     %016x %08x\n" % (base, limit)
            self.reject(self.changed("idtr-store", "qemu_lazy_flags", value), "loaded IDTR differs")

    def test_private_pre_admission_results_are_exact(self):
        for occurrence, value in ((0, 0), (1, 1), (1, (1 << 32) + 2), (2, 2)):
            self.reject(self.changed("idtr-pre-return", "rax", value, occurrence), "helper call/return")

    def test_alias_cannot_execute_sidt_and_bad_idtr_cannot_enter_original_f32(self):
        for new_name, before in (("idtr-store", "idtr-pre-return"), ("detach-body-enter", "idtr-bad-return")):
            rows = copy.deepcopy(self.rows)
            point = next(i for i, row in enumerate(rows) if row.get("name") == before)
            rows.insert(point, copy.deepcopy(next(row for row in rows if row.get("name") == new_name)))
            self.reject(rows, "boundary chain")

    def test_healthy_original_detach_requires_native_post_sidt(self):
        self.reject(self.changed("idtr-post-return", "rax", 1), "helper call/return")
        rows = copy.deepcopy(self.rows)
        rows.remove([row for row in rows if row.get("name") == "idtr-store"][-1])
        self.reject(rows, "boundary chain")

    def test_public_results_are_full_width(self):
        for name, value in (("alias-return", 0), ("idtr-bad-return", (1 << 32) + 1), ("detach-return", 2)):
            self.reject(self.changed(name, "rax", value), "full-width public result")

    def test_actual_sidt_destination_and_stack_are_bound(self):
        self.reject(self.changed("idtr-store", "rdx", self.symbols["idt"]), "SIDT destination")
        self.reject(self.changed("idtr-store", "rsp", self.symbols["task0_stack_top"]), "control stack")
        self.reject(self.changed("idtr-store", "rbp", 0), "SIDT destination")

    def test_native_argument_and_result_banks_are_bound(self):
        self.reject(self.changed("idtr-detach-body-enter", "rdi", 0), "public-to-private")
        self.reject(self.changed("idtr-probe-body-enter", "rsi", 0), "helper call/return")
        self.reject(self.changed("detach-body-enter", "rdi", 0), "f32 private argument")
        self.reject(self.changed("quiet-body-enter", "rsi", 0), "quiet-call geometry")

    def test_if_and_control_register_checks_cover_actual_sidt(self):
        self.reject(self.changed("idtr-store", "rfl", 0x202), "live IF/DF")
        self.reject(self.changed("idtr-probe-body-enter", "cr4", 0x30), "paging/control state")

    def test_public_export_preserves_nonvolatile_registers(self):
        self.reject(self.changed("alias-return", "r13", 0), "preserved GPRs")
        self.reject(self.changed("detach-return", "rbx", 0), "preserved GPRs")

    def test_stopped_entry_and_sidt_notifications_add_no_execution_credit(self):
        rows = copy.deepcopy(self.rows)
        for name in ("detach-enter", "idtr-store"):
            at = next(i for i, row in enumerate(rows) if row.get("name") == name)
            stopped = copy.deepcopy(rows[at])
            stopped["stopped_before"] = True
            rows.insert(at, stopped)
        result = self.observe(rows)
        self.assertEqual(len(result["teardown_unexecuted_notifications"]), 2)
        self.assertEqual(result["actual_native_sidt_stores"], 4)
        self.assertEqual(result["actual_idtr_guarded_exports"], 4)

    def test_actual_native_or_original_records_cannot_be_dropped(self):
        for name in ("idtr-store", "irq-enter", "release-step-return"):
            rows = copy.deepcopy(self.rows)
            rows.remove(next(row for row in rows if row.get("name") == name))
            with self.assertRaises(ValueError):
                self.observe(rows)

    def test_source_inverse_and_fixed_new_scratch_preserve_complete_v3(self):
        result = source.check(ROOT)
        self.assertTrue(result["complete_parent_inverse"])
        self.assertEqual(len(result["edits"]), 5)
        self.assertEqual(result["native_sidt_scratch_relative_offset"], 211296)
        self.assertEqual(result["subject_executions"], 0)
        with self.assertRaisesRegex(ValueError, "Qualified v3"):
            source.derive((ROOT / source.PARENT).read_bytes() + b"\n")

    def test_full_descriptor_and_all_reserved_tail_bits_are_checked(self):
        base, limit = 0x123000, 4095
        expected = struct.pack("<HQ6x", limit, base)
        self.assertEqual(e.descriptor(expected, base, limit)["base"], base)
        for index in range(16):
            for bit in range(8):
                changed = bytearray(expected)
                changed[index] ^= 1 << bit
                with self.assertRaisesRegex(ValueError, "complete descriptor"):
                    e.descriptor(bytes(changed), base, limit)
        with self.assertRaisesRegex(ValueError, "complete descriptor"):
            e.descriptor(expected, base + (1 << 48), limit)
        with self.assertRaisesRegex(ValueError, "complete descriptor"):
            e.descriptor(expected, base, limit, unchanged_zero=True)

    def test_absent_or_duplicate_cpu_idtr_fields_are_refused(self):
        line = "IDT=     %016x 00000fff\n" % self.symbols["idt"]
        for value in ("", line + line):
            self.reject(self.changed("detach-enter", "qemu_lazy_flags", value), "IDTR observation is absent or duplicated")


if __name__ == "__main__":
    unittest.main()
