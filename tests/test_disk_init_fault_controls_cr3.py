#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""CR3 adapter controls using inert ELF fixtures; no HIA or guest execution."""
from __future__ import annotations
import contextlib
import copy
import io
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_cr3_support as cr3
import disk_init_fault_controls_matrix_support as roles
import test_guest_disk_init_fault_controls_cr3 as runner
import test_disk_init_cr3_refusal as original

SOURCE = """.set HIGH_ALIAS,0xffff800000000000
.section .text
.global _start, paging_activate_arguments_site, paging_activate_call_site
.global paging_activate_call_return, native_disk_init_paging_activate
.global paging_reload_state, pml4
_start:
    nop
    .balign 16
paging_activate_arguments_site:
    leaq paging_reload_state(%rip),%rdi
    movl $32,%esi
    leaq pml4(%rip),%rdx
    leaq pml4(%rip),%rcx
    movl $32,%r8d
paging_activate_call_site:
    call native_disk_init_paging_activate
paging_activate_call_return:
    hlt
    .balign 16
native_disk_init_paging_activate:
    xor %eax,%eax
    ret
.section .data
paging_reload_state:
    .zero 32
    .balign 4096
pml4:
    .zero 4096
.section .note.GNU-stack,"",@progbits
"""


def changed_symbol(raw, name, value):
    """Edit one real ELF symbol record for a parser/role negative control."""
    parsed = original.support.elf(raw)
    table = parsed["sections"][".symtab"]
    strings = next(s["data"] for s in parsed["sections"].values() if s["index"] == table["link"])
    changed = bytearray(raw)
    for at in range(table["offset"], table["offset"] + table["size"], table["stride"]):
        name_at = struct.unpack_from("<I", raw, at)[0]
        if strings[name_at:].split(b"\0", 1)[0].decode() == name:
            struct.pack_into("<Q" if parsed["bits"] == 64 else "<I", changed,
                             at + (8 if parsed["bits"] == 64 else 4), value)
            return bytes(changed)
    raise AssertionError("Fixture symbol missing: " + name)


class OperandControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="cr3-inert-elf-controls-")
        cls.images = {}
        programs = {
            "parent": SOURCE,
            "stale-expected-root": SOURCE.replace("leaq pml4(%rip),%rdx", "leaq pml4+4096(%rip),%rdx"),
            "invalid-physical-width": SOURCE.replace("movl $32,%r8d", "movl $31,%r8d"),
        }
        for name, source in programs.items():
            directory = Path(cls.temporary.name) / name
            directory.mkdir()
            (directory / "caller.S").write_text(source)
            commands = [
                ["as", "--64", "-o", "caller.o", "caller.S"],
                ["ld", "--build-id=none", "-nostdlib", "-e", "_start", "-Ttext=0x100000",
                 "-Tdata=0x400000", "-o", "guest.elf", "caller.o"],
                ["objcopy", "-O", "elf32-i386", "guest.elf", "guest32.elf"],
            ]
            for argv in commands:
                tool = shutil.which(argv[0])
                if tool is None:
                    raise RuntimeError("Inert ELF controls require binutils: " + argv[0])
                subprocess.run([tool, *argv[1:]], cwd=directory, check=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            cls.images[name] = {64: (directory / "guest.elf").read_bytes(),
                                32: (directory / "guest32.elf").read_bytes()}
        parsed = original.support.elf(cls.images["parent"][64])
        cls.symbols = {name: row["value"] for name, row in parsed["symbols"].items()}
        base = cls.symbols["native_disk_init_paging_activate"]
        cls.native_ranges = [(base, base + 3)]

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def derive(self, bits=64, name="stale-expected-root", **changes):
        values = dict(raw=self.images["parent"][bits], bits=bits, symbols=self.symbols, name=name,
                      elf=original.support.elf, argument_bytes=original.argument_bytes,
                      native_ranges=self.native_ranges)
        values.update(changes)
        return cr3.derive_bytes(**values)

    def test_independent_assembler_matches_every_byte_in_both_formats(self):
        for name in ("stale-expected-root", "invalid-physical-width"):
            proofs = []
            for bits in (64, 32):
                with self.subTest(name=name, bits=bits):
                    actual, proof = self.derive(bits, name)
                    self.assertEqual(actual, self.images[name][bits])
                    self.assertEqual(len(actual), proof["complete_file_bytes_compared"])
                    parsed = original.support.elf(actual)
                    site = self.symbols["paging_activate_arguments_site"]
                    text = parsed["sections"][".text"]
                    offset = text["offset"] + site - text["address"]
                    parent = self.images["parent"][bits]
                    self.assertEqual(actual[:offset], parent[:offset])
                    self.assertEqual(actual[offset + 32:], parent[offset + 32:])
                    allowed = range(15, 19) if name == "stale-expected-root" else range(28, 32)
                    changes = [i - offset for i, (old, new) in enumerate(zip(parent, actual, strict=True)) if old != new]
                    self.assertTrue(changes and all(i in allowed for i in changes))
                    self.assertEqual(proof["expected_refusal_status"], 9 if name == "stale-expected-root" else 6)
                    proofs.append([{k: v for k, v in row.items() if k != "file_offset"}
                                   for row in proof["changed_bytes"]])
            self.assertEqual(proofs[0], proofs[1])

    def test_only_absolute_symbols_may_narrow_in_elf32(self):
        parsed = original.support.elf(self.images["parent"][32])
        self.assertEqual(self.symbols["HIGH_ALIAS"], 0xffff800000000000)
        self.assertEqual(parsed["symbols"]["HIGH_ALIAS"]["section"], 0xfff1)
        self.assertEqual(parsed["symbols"]["HIGH_ALIAS"]["value"], 0)
        self.derive(32)
        changed = dict(self.symbols, pml4=self.symbols["pml4"] + (1 << 32))
        with self.assertRaisesRegex(ValueError, "symbols"):
            self.derive(32, symbols=changed)
        raw = changed_symbol(self.images["parent"][32], "HIGH_ALIAS", 1)
        with self.assertRaisesRegex(ValueError, "symbols"):
            self.derive(32, raw=raw)

    def test_parent_opcode_displacements_and_call_target_are_bound(self):
        for bits in (64, 32):
            parsed = original.support.elf(self.images["parent"][bits])
            section = parsed["sections"][".text"]
            offset = section["offset"] + self.symbols["paging_activate_arguments_site"] - section["address"]
            for relative in (0, 3, 7, 8, 12, 15, 19, 22, 26, 28, 32, 33, 36):
                raw = bytearray(self.images["parent"][bits])
                raw[offset + relative] ^= 1
                with self.subTest(bits=bits, relative=relative), self.assertRaisesRegex(ValueError, "bytes|call target"):
                    self.derive(bits, raw=bytes(raw))

    def test_wrong_formats_symbol_geometry_or_native_overlap_refused(self):
        with self.assertRaisesRegex(ValueError, "symbols"):
            self.derive(32, raw=self.images["parent"][64])
        with self.assertRaisesRegex(ValueError, "variant"):
            self.derive(name="other-root")
        site = self.symbols["paging_activate_arguments_site"]
        for intervals in ([], [(site - 1, site + 1)], [(site + 36, site + 40)]):
            with self.subTest(intervals=intervals), self.assertRaisesRegex(ValueError, "native object"):
                self.derive(native_ranges=intervals)
        for name in ("paging_activate_call_site", "paging_activate_call_return"):
            symbols = dict(self.symbols)
            symbols[name] += 1
            raw = changed_symbol(self.images["parent"][64], name, symbols[name])
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "geometry"):
                self.derive(raw=raw, symbols=symbols)


def scope_fixture():
    built = dict(schema=roles.RUNTIME_SCHEMA, status="BUILT", runtime_qualified=False,
        default_profile_changed=False, full_linux_acceptance="HOLD", native_linked_object_count=102,
        guest_executions=0, privileged_host_calls=0, original101_verifier_completed=True,
        executable={"image": {"path": "/candidate/kernel.elf", "bytes": 17, "sha256": "candidate"}})
    results = []
    for case in cr3.cases():
        observed = dict(status="PASS", native_refusal_status=9 if case["refusal"] == "stale-expected-root" else 6,
            native_cr3_calls=1, no_cr3_change_observed=True, stale_root_was_not_activated=True,
            backing_disk_unchanged=True, standard_caller_binding_claimed=False,
            actual_syscalls=0, completed_returns=0, device_initialization_calls=0, snapshot_calls=0)
        results.append(dict(case=case, result=dict(status="PASS", observations=observed)))
    report = dict(original_image=built["executable"]["image"], full_linux_acceptance="HOLD",
        test_only_caller_variants=True, original_observer_body_reused=True,
        standard_caller_binding_claimed=False, default_profile_changed=False, runtime_qualified=False,
        full_runtime_consumer_matrix_qualified=False, native_implementation_changed=False,
        live_guest_memory_modified=False, live_cpu_control_state_modified=False, general_recovery_or_smp_claimed=False,
        results=results, variants={name: {} for name in cr3.CATALOG}, boots=4, native_cr3_refusals=4,
        actual_syscalls=0, completed_returns=0, candidate_native_objects=102, privileged_host_calls=0,
        new_native_compiler_executions=0, new_boot_assembler_executions=0, user_program_assembler_executions=4,
        full_cr3_4_matrix_qualified=True)
    return report, built


class ScopeControls(unittest.TestCase):
    def test_exact_original_contract_and_current_target_inventory(self):
        self.assertEqual(cr3.CATALOG, original.CASES)
        self.assertEqual(cr3.CATALOG, {
            "stale-expected-root": dict(expected_delta=4096, physical_bits=32, status=9),
            "invalid-physical-width": dict(expected_delta=0, physical_bits=31, status=6)})
        self.assertEqual([(c["refusal"], c["board"]) for c in cr3.cases()],
            [(name, board) for name in ("stale-expected-root", "invalid-physical-width") for board in ("pc", "q35")])
        self.assertTrue(all(c["readonly"] and c["ram_mib"] == 64 and c["block_size"] == 1024 and
                            c["module_bytes"] == 0 and c["variant"] == "a" for c in cr3.cases()))
        inventory = cr3.workflow_inventory()
        self.assertEqual(inventory["target_count"], 83)
        self.assertEqual(inventory["selected_targets"], ["test-disk-init-cr3-refusal"])

    def test_partial_or_promoted_report_refused(self):
        report, built = scope_fixture()
        cr3.scope(report, built)
        for key in ("standard_caller_binding_claimed", "default_profile_changed", "runtime_qualified",
                    "full_runtime_consumer_matrix_qualified", "native_implementation_changed",
                    "live_guest_memory_modified", "live_cpu_control_state_modified", "general_recovery_or_smp_claimed"):
            changed = copy.deepcopy(report)
            changed[key] = True
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "scope"):
                cr3.scope(changed, built)
        changed = copy.deepcopy(report)
        changed["results"].pop()
        with self.assertRaisesRegex(ValueError, "inventory"):
            cr3.scope(changed, built)
        for key, value in (("boots", 2), ("new_native_compiler_executions", 1),
                           ("new_boot_assembler_executions", 1), ("user_program_assembler_executions", 1)):
            changed = dict(report, **{key: value})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "totals"):
                cr3.scope(changed, built)

    def test_refusal_before_device_and_no_success_relabel(self):
        report, built = scope_fixture()
        for key, value in (("native_refusal_status", 0), ("native_cr3_calls", True),
                           ("no_cr3_change_observed", False), ("device_initialization_calls", 1),
                           ("snapshot_calls", 1), ("actual_syscalls", 1), ("completed_returns", 1)):
            changed = copy.deepcopy(report)
            changed["results"][0]["result"]["observations"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "observation"):
                cr3.scope(changed, built)

    def test_cli_cannot_select_subset_or_abbreviate_roles(self):
        for argv in (["--runtime-r", "/runtime/report.json"], ["--smoke"], ["--case", "cr3-stale-expected-root-pc"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parser().parse_args(argv)


if __name__ == "__main__":
    unittest.main(verbosity=2)
