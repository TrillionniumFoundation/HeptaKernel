#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Loader-alias adapter controls; inert assembly has no native or guest credit."""
from __future__ import annotations
import contextlib
import copy
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_alias_support as alias
import disk_init_fault_controls_matrix_support as roles
import test_guest_disk_init_fault_controls_alias as runner
import test_disk_init_loader_alias_retire_refusal as original

SOURCE = b""".set HIGH_ALIAS,0xffff800000000000
.section .text
.global _start, native_disk_init_loader_alias_retire_start
_start:
    nop
elf_pages_guard_return:
loader_alias_retire_arguments_site:
    leaq paging_request(%rip),%rdi
    leaq pml4(%rip),%rsi
    leaq loader_alias_retire_receipt(%rip),%rdx
    leaq loader_alias_retire_state(%rip),%rcx
loader_alias_retire_call_site:
    call native_disk_init_loader_alias_retire_start
loader_alias_retire_call_return:
    testq %rax,%rax
    jne fatal_status
loader_alias_retire_guard_return:
anon_init_arguments_site:
    hlt
    .fill 256,1,0x90
fatal_status:
    hlt
native_disk_init_loader_alias_retire_start:
    xor %eax,%eax
    ret
.section .data
paging_request:
    .zero 320
loader_alias_retire_receipt:
    .zero 64
loader_alias_retire_state:
    .zero 16
    .balign 4096
pml4:
    .zero 24576
.section .note.GNU-stack,"",@progbits
"""

REPEAT = b"""loader_alias_replay_arguments_site:
    leaq paging_request(%rip),%rdi
    leaq pml4(%rip),%rsi
    leaq loader_alias_retire_receipt(%rip),%rdx
    leaq loader_alias_retire_state(%rip),%rcx
loader_alias_replay_call_site:
    call native_disk_init_loader_alias_retire_start
loader_alias_replay_call_return:
    testq %rax,%rax
    jne fatal_status
loader_alias_replay_guard_return:
"""


class CallerControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="alias-inert-elf-controls-")
        cls.images, cls.symbols, cls.ranges = {}, {}, {}
        cls.sources = {
            "parent": SOURCE,
            "unaligned-request": SOURCE.replace(b"leaq paging_request(%rip),%rdi", b"leaq paging_request+1(%rip),%rdi"),
            "occupied-receipt-replay": SOURCE.replace(b"loader_alias_retire_guard_return:\n",
                b"loader_alias_retire_guard_return:\n" + REPEAT),
        }
        for name, source in cls.sources.items():
            directory = Path(cls.temporary.name) / name
            directory.mkdir()
            (directory / "caller.S").write_bytes(source)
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
            parsed = original.support.elf(cls.images[name][64])
            cls.symbols[name] = {name: row["value"] for name, row in parsed["symbols"].items()}
            base = cls.symbols[name]["native_disk_init_loader_alias_retire_start"]
            cls.ranges[name] = [(base, base + 3)]

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def bind(self, name, bits=64, **changed):
        values = dict(raw=self.images[name][bits], bits=bits, symbols=self.symbols[name], case=alias.CATALOG[name],
                      elf=original.support.elf, native_ranges=self.ranges[name])
        values.update(changed)
        return alias.bind_caller(**values)

    def test_unaligned_derivation_matches_independent_assembly_entire_files(self):
        for bits in (64, 32):
            with self.subTest(bits=bits):
                parent = self.images["parent"][bits]
                changed, proof = alias.derive_unaligned(parent, bits, self.symbols["parent"],
                    original.support.elf, self.ranges["parent"])
                self.assertEqual(changed, self.images["unaligned-request"][bits])
                self.assertEqual(proof["complete_file_bytes_compared"], len(parent))
                offset = proof["binding"]["caller_segments"][0]["file_offset"]
                self.assertEqual(changed[:offset + 3], parent[:offset + 3])
                self.assertEqual(changed[offset + 7:], parent[offset + 7:])
                self.assertEqual(self.symbols["parent"], self.symbols["unaligned-request"])

    def test_original_replay_source_insertion_and_both_full64_call_blocks(self):
        self.assertEqual(original.REPLAY, REPEAT)
        self.assertEqual(alias.source_replay(SOURCE, original), self.sources["occupied-receipt-replay"])
        for bits in (64, 32):
            binding = self.bind("occupied-receipt-replay", bits)
            self.assertEqual(binding["retirement_calls_bound"], 2)
            self.assertEqual(binding["status_guard_bits"], 64)
            rows = binding["caller_segments"]
            self.assertEqual([row["bytes"] for row in rows], [42, 42])
            self.assertEqual(rows[0]["address"] + 42, rows[1]["address"])
            self.assertTrue(all(bytes.fromhex(row["hex"])[33:38] == b"\x48\x85\xc0\x0f\x85" for row in rows))
            self.assertTrue(binding["repeated_call_uses_identical_valid_arguments"])

    def test_elf32_absolute_conversion_never_masks_real_addresses(self):
        for name in alias.CATALOG:
            binding = self.bind(name, 32)
            self.assertEqual(binding["absolute_symbol_width_conversions"],
                             {"HIGH_ALIAS": dict(elf64=0xffff800000000000, elf32=0)})
            symbols = dict(self.symbols[name])
            symbols["paging_request"] += 1 << 32
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "symbols"):
                self.bind(name, 32, symbols=symbols)

    def test_argument_call_and_full64_guard_corruption_refused(self):
        for name in alias.CATALOG:
            for bits in (64, 32):
                binding = self.bind(name, bits)
                for row in binding["caller_segments"]:
                    for position in (0, 3, 7, 10, 14, 17, 21, 24, 28, 29, 33, 36, 37, 38, 41):
                        changed = bytearray(self.images[name][bits])
                        changed[row["file_offset"] + position] ^= 1
                        with self.subTest(name=name, bits=bits, prefix=row["prefix"], position=position):
                            with self.assertRaisesRegex(ValueError, "exact caller bytes"):
                                self.bind(name, bits, raw=bytes(changed))

    def test_wrong_replay_policy_native_overlap_and_duplicate_source_refused(self):
        with self.assertRaisesRegex(ValueError, "continuation"):
            self.bind("occupied-receipt-replay", case=alias.CATALOG["unaligned-request"])
        site = self.symbols["occupied-receipt-replay"]["loader_alias_replay_arguments_site"]
        for intervals in ([], [(site + 41, site + 44)]):
            with self.subTest(intervals=intervals), self.assertRaisesRegex(ValueError, "native object"):
                self.bind("occupied-receipt-replay", native_ranges=intervals)
        for raw in (SOURCE + original.GUARD, SOURCE + original.ARGUMENTS,
                    self.sources["occupied-receipt-replay"]):
            with self.assertRaisesRegex(ValueError, "anchors"):
                alias.source_replay(raw, original)


def scope_fixture():
    built = dict(schema=roles.RUNTIME_SCHEMA, status="BUILT", runtime_qualified=False,
        default_profile_changed=False, full_linux_acceptance="HOLD", native_linked_object_count=102,
        guest_executions=0, privileged_host_calls=0, original101_verifier_completed=True,
        executable={"image": {"path": "/candidate/kernel.elf", "bytes": 17, "sha256": "candidate"}})
    results = []
    for case in alias.cases():
        replay = case["refusal"] == "occupied-receipt-replay"
        retirement = dict(status="PASS", native_calls=2 if replay else 1, native_status=17 if replay else 6,
            native_successes=int(replay), native_refusals=1, retired=replay,
            occupied_receipt_replay_refused=replay, page_free_or_smp_shootdown_qualified=False)
        observed = dict(status="PASS", phase=8, native_refusal_status=17 if replay else 6,
            native_loader_alias_retire=retirement, all_six_claims_retained=True, backing_disk_unchanged=True,
            standard_caller_binding_claimed=False, actual_syscalls=0, completed_returns=0,
            kernel_page_allocations=6, kernel_page_frees=0, initialized_physical_bytes_compared=20480)
        results.append(dict(case=case, result=dict(status="PASS", observations=observed)))
    report = dict(original_image=built["executable"]["image"], full_linux_acceptance="HOLD",
        test_only_caller_variants=True, original_observer_body_reused=True, standard_caller_binding_claimed=False,
        default_profile_changed=False, runtime_qualified=False, full_runtime_consumer_matrix_qualified=False,
        native_implementation_changed=False, live_guest_memory_modified=False, live_cpu_control_state_modified=False,
        initial_frame_release_qualified=False, general_recovery_or_smp_claimed=False,
        historical_reports_rewritten=False, validator_functions_replaced=False,
        results=results, variants={name: {} for name in alias.CATALOG}, boots=4,
        actual_native_retirement_calls=6, native_successes=2, native_refusals=4, actual_syscalls=0, completed_returns=0,
        candidate_native_objects=102, actual_user_page_allocations=24, actual_page_frees=0,
        initialized_code_data_bytes_compared=81920, opaque_stack_pages=4, privileged_host_calls=0,
        new_native_compiler_executions=0, new_boot_assembler_executions=1, new_linker_executions=1,
        new_elf_converter_executions=1, user_program_assembler_executions=4,
        full_alias4_matrix_qualified=True, native_statuses_exercised=[0, 6, 17])
    return report, built


class ScopeControls(unittest.TestCase):
    def test_original_closed_case_catalog_and_current_workflow(self):
        self.assertEqual(alias.CATALOG, original.CASES)
        self.assertEqual(alias.CATALOG, {
            "unaligned-request": dict(calls=1, status=6, retired=False, request_delta=1),
            "occupied-receipt-replay": dict(calls=2, status=17, retired=True, request_delta=0)})
        self.assertEqual([(case["refusal"], case["board"]) for case in alias.cases()],
            [(name, board) for name in ("unaligned-request", "occupied-receipt-replay") for board in ("pc", "q35")])
        self.assertTrue(all(case["readonly"] and case["ram_mib"] == 64 and case["block_size"] == 1024 and
                            case["module_bytes"] == 0 and case["variant"] == "a" for case in alias.cases()))
        inventory = alias.workflow_inventory()
        self.assertEqual(inventory["target_count"], 83)
        self.assertEqual(inventory["selected_targets"], ["test-disk-init-loader-alias-retire-refusal"])

    def test_refusal_is_not_reclamation_or_standard_caller_acceptance(self):
        report, built = scope_fixture()
        alias.scope(report, built)
        for key in ("standard_caller_binding_claimed", "default_profile_changed", "runtime_qualified",
                    "full_runtime_consumer_matrix_qualified", "native_implementation_changed",
                    "live_guest_memory_modified", "live_cpu_control_state_modified", "initial_frame_release_qualified",
                    "general_recovery_or_smp_claimed", "historical_reports_rewritten", "validator_functions_replaced"):
            changed = dict(report, **{key: True})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "scope"):
                alias.scope(changed, built)
        for key, value in (("all_six_claims_retained", False), ("kernel_page_frees", 1),
                           ("initialized_physical_bytes_compared", 16384), ("native_refusal_status", 0)):
            changed = copy.deepcopy(report)
            changed["results"][0]["result"]["observations"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "observation"):
                alias.scope(changed, built)

    def test_wrong_calls_subset_and_compilation_accounting_refused(self):
        report, built = scope_fixture()
        changed = copy.deepcopy(report)
        changed["results"].pop()
        with self.assertRaisesRegex(ValueError, "inventory"):
            alias.scope(changed, built)
        changed = copy.deepcopy(report)
        changed["results"][2]["result"]["observations"]["native_loader_alias_retire"]["native_calls"] = 1
        with self.assertRaisesRegex(ValueError, "observation"):
            alias.scope(changed, built)
        for key, value in (("new_native_compiler_executions", 1), ("new_boot_assembler_executions", 0),
                           ("new_linker_executions", 0), ("new_elf_converter_executions", 0),
                           ("user_program_assembler_executions", 1), ("actual_native_retirement_calls", 4)):
            changed = dict(report, **{key: value})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "totals"):
                alias.scope(changed, built)

    def test_cli_requires_complete_campaign_and_exact_roles(self):
        for argv in (["--runtime-r", "/runtime/report.json"], ["--smoke"], ["--case", "alias-unaligned-request-pc"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parser().parse_args(argv)


if __name__ == "__main__":
    unittest.main(verbosity=2)
