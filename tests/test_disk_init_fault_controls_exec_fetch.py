#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exec-fetch adapter controls; no HIA compilation or guest execution credit."""
from __future__ import annotations
import contextlib
import copy
import io
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_exec_fetch_support as fetch
import disk_init_fault_controls_matrix_support as roles
import test_guest_disk_init_fault_controls_exec_fetch as runner
import test_disk_init_exec_fetch_runtime as original


def inert_disk(kind, block_size):
    """Small authored ext2 metadata sample, never mounted or executed."""
    disk = bytearray(4194304)
    def u16(at, value):
        struct.pack_into("<H", disk, at, value)
    def u32(at, value):
        struct.pack_into("<I", disk, at, value)
    first_data = 1 if block_size == 1024 else 0
    u32(1024, 32)
    u32(1028, len(disk) // block_size)
    u32(1044, first_data)
    u32(1048, 0 if block_size == 1024 else 2)
    u32(1064, 16)
    u16(1080, 0xef53)
    u32(1100, 1)
    u16(1112, 128)
    descriptor = (first_data + 1) * block_size
    u32(descriptor + 8, 4)
    u32(descriptor + 32 + 8, 8)

    def inode(number, mode, size, block, links=1, sectors=2):
        group, index = divmod(number - 1, 16)
        offset = (4 if group == 0 else 8) * block_size + index * 128
        u16(offset, mode)
        u32(offset + 4, size & 0xffffffff)
        u16(offset + 26, links)
        u32(offset + 28, sectors)
        u32(offset + 40, block)
        if mode & 0xf000 == 0x8000:
            u32(offset + 108, size >> 32)
        return offset

    def directory(block, entries):
        at = block * block_size
        for index, (number, name, type_) in enumerate(entries):
            length = (8 + len(name) + 3) & ~3
            if index == len(entries) - 1:
                length = (block + 1) * block_size - at
            struct.pack_into("<IHBB", disk, at, number, length, len(name), type_)
            disk[at + 8:at + 8 + len(name)] = name
            at += length

    inode(2, 0o40755, block_size, 20, links=3)
    inode(12, 0o40755, block_size, 21, links=2)
    directory(20, [(2, b".", 2), (2, b"..", 2), (12, b"bin", 2)])
    number = 0 if kind == "missing-init" else 18
    directory(21, [(12, b".", 2), (2, b"..", 2), (number, b"init", 2 if kind == "directory-init" else 1)])
    mode = 0o40755 if kind == "directory-init" else 0o100644
    size = block_size if kind == "directory-init" else 65537 if kind == "oversize-init" else 0 if kind == "empty-init" else 4352
    block = len(disk) // block_size + 7 if kind == "bad-read-block" else 22
    offset = inode(18, mode, size, block)
    fixture = dict(block_size=block_size, metadata={}, files={})
    if number:
        fixture["metadata"]["/bin/init"] = [18, mode, size, block_size, 2, 1]
        fixture["files"]["/bin/init"] = {}
    if kind == "bad-read-block":
        fixture["invalid_first_data_block"] = block
    return disk, fixture, offset


class DiskConditionControls(unittest.TestCase):
    def test_all_five_conditions_and_both_geometries_with_second_inode_group(self):
        for kind in fetch.KINDS:
            for block_size in (1024, 4096):
                disk, fixture, offset = inert_disk(kind, block_size)
                with self.subTest(kind=kind, block_size=block_size):
                    proof = fetch.bind_disk_condition(disk, fixture, kind)
                    self.assertFalse(proof["native_parser_results_used_as_expected"])
                    if kind == "missing-init":
                        self.assertIsNone(proof["inode"])
                    else:
                        self.assertEqual(proof["inode"]["number"], 18)
                        self.assertEqual(proof["inode"]["offset"], offset)

    def test_kind_metadata_and_invalid_block_cannot_be_relabelled(self):
        disk, fixture, offset = inert_disk("bad-read-block", 4096)
        changed = copy.deepcopy(fixture)
        changed["metadata"]["/bin/init"][2] = 0
        with self.assertRaisesRegex(ValueError, "metadata"):
            fetch.bind_disk_condition(disk, changed, "bad-read-block")
        struct.pack_into("<I", disk, offset + 40, 1024 + 8)
        with self.assertRaisesRegex(ValueError, "invalid block"):
            fetch.bind_disk_condition(disk, fixture, "bad-read-block")
        for kind in ("directory-init", "oversize-init", "empty-init"):
            disk, fixture, _ = inert_disk(kind, 1024)
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "still resolves"):
                fetch.bind_disk_condition(disk, fixture, "missing-init")

    def test_full_u64_size_and_directory_type_are_bound(self):
        disk, fixture, offset = inert_disk("oversize-init", 4096)
        struct.pack_into("<I", disk, offset + 108, 1)
        with self.assertRaisesRegex(ValueError, "metadata"):
            fetch.bind_disk_condition(disk, fixture, "oversize-init")
        disk, fixture, offset = inert_disk("directory-init", 1024)
        struct.pack_into("<H", disk, offset, 0o100755)
        fixture["metadata"]["/bin/init"][1] = 0o100755
        with self.assertRaisesRegex(ValueError, "not a directory"):
            fetch.bind_disk_condition(disk, fixture, "directory-init")

    def test_malformed_directory_and_extents_refused_before_unbounded_reads(self):
        disk, fixture, _ = inert_disk("empty-init", 1024)
        edits = [("<I", 1048, 0xffffffff), ("<I", 1064, 0), ("<I", 2 * 1024 + 8, 0xffffffff),
                 ("<H", 21 * 1024 + 4, 0), ("<H", 21 * 1024 + 4, 1025),
                 ("<I", 4 * 1024 + 128 + 40, 4097)]
        for format_, at, value in edits:
            changed = bytearray(disk)
            struct.pack_into(format_, changed, at, value)
            with self.subTest(at=at, value=value), self.assertRaises(ValueError):
                fetch.bind_disk_condition(changed, fixture, "empty-init")


def filesystem_tools_available():
    try:
        return all(original.fixtures.executable(name).is_file() for name in ("mke2fs", "debugfs", "e2fsck"))
    except RuntimeError:
        return False


class OriginalFilesystemControls(unittest.TestCase):
    @unittest.skipUnless(filesystem_tools_available(),
                         "Original fixture integration requires e2fsprogs; metadata controls still run")
    def test_actual_original_mutator_and_independent_disk_reader_all_five_kinds(self):
        with tempfile.TemporaryDirectory(prefix="exec-fetch-original-fixtures-") as temporary:
            root = Path(temporary)
            program = original.support.user_program(root / "program", 0, "a")
            tools = {name: roles.identity(original.fixtures.executable(name)) for name in ("debugfs", "e2fsck")}
            for case in fetch.cases()[:5]:
                directory = root / case["name"]
                directory.mkdir()
                fixture = original.support.make_disk(directory / "disk", program, case["block_size"], 0)
                fixture = original.mutate_fixture(directory, fixture, case["kind"], 0)
                with self.subTest(kind=case["kind"]):
                    fetch.bind_disk_condition(Path(fixture["image"]).read_bytes(), fixture, case["kind"])
                    fetch.mutation_commands(directory, fixture, case["kind"], original, tools)


def scope_fixture():
    built = dict(schema=roles.RUNTIME_SCHEMA, status="BUILT", runtime_qualified=False,
        default_profile_changed=False, full_linux_acceptance="HOLD", native_linked_object_count=102,
        guest_executions=0, privileged_host_calls=0, original101_verifier_completed=True,
        executable={"image": {"path": "/candidate/kernel.elf", "bytes": 17, "sha256": "candidate"}})
    results = []
    phases = dict(zip(original.KINDS, (5, 6, 5, 7, 6), strict=True))
    for case in fetch.cases():
        count = 1 if case["kind"] in ("missing-init", "oversize-init") else 2
        observed = dict(status="PASS", kind=case["kind"], actual_syscalls=0, completed_returns=0,
            native_exec_fetch=dict(attempted=True, original_parser_object_preserved=True, parser_calls=count,
                private_bytes_compared=256, complete_stat_reply_bytes_compared=48,
                last_parser_phase=5 if count == 1 else 6, assembly_parser_adapter_calls=0),
            native_import_prepare=dict(final_phase=phases[case["kind"]], final_import_count=1, complete_runtime_bytes_compared=512),
            complete_native_elf_envelope_bytes_compared=65576, full_device_snapshot_bytes_compared=4194304,
            snapshot_calls=1, sector_reads=8192, actual_native_entry_from_disk=False, execve_qualified=False)
        results.append(dict(case=case, result=dict(status="PASS", observations=observed,
            runtime_image=built["executable"]["image"], disk_unchanged=True)))
    report = dict(runtime_image=built["executable"]["image"], full_linux_acceptance="HOLD",
        original_mutation_body_reused=True, original_observer_body_reused=True, one_runtime_image_for_all_cases=True,
        original_parser_object_preserved=True, default_profile_changed=False, runtime_qualified=False,
        full_runtime_consumer_matrix_qualified=False, prior_guest_credit_transferred=False,
        historical_reports_rewritten=False, validator_functions_replaced=False, original_consumer_main_executed=False,
        execve_qualified=False, initial_frame_release_qualified=False, general_recovery_or_smp_claimed=False,
        results=results, boots=10, real_stat_calls=10, real_read_calls=6, actual_syscalls=0, completed_returns=0,
        private_work_bytes_compared=2560, full_file_stat_bytes_compared=480, full_elf_envelope_bytes_compared=655760,
        complete_readonly_disk_bytes_compared=41943040, candidate_native_objects=102, privileged_host_calls=0,
        new_native_compiler_executions=0, new_boot_assembler_executions=0, user_program_assembler_executions=10,
        full_exec_fetch10_matrix_qualified=True)
    return report, built


class ScopeControls(unittest.TestCase):
    def test_exact_original_cases_geometry_phase_and_current_target(self):
        self.assertEqual(fetch.KINDS, original.KINDS)
        self.assertEqual([(case["board"], case["kind"]) for case in fetch.cases()],
                         [(board, kind) for board in ("pc", "q35") for kind in original.KINDS])
        self.assertEqual([case["block_size"] for case in fetch.cases()], [1024, 1024, 4096, 1024, 4096] * 2)
        self.assertEqual([fetch.PHASES[kind] for kind in original.KINDS], [5, 6, 5, 7, 6])
        self.assertEqual([fetch.STATUSES[kind] for kind in original.KINDS], [-2, -21, -27, 1, -5])
        self.assertTrue(all(case["readonly"] and case["ram_mib"] == 64 and case["module_bytes"] == 0
                            for case in fetch.cases()))
        inventory = fetch.workflow_inventory()
        self.assertEqual(inventory["target_count"], 83)
        self.assertEqual(inventory["selected_targets"], ["test-disk-init-exec-fetch-runtime"])

    def test_partial_or_promoted_report_cannot_acquire_acceptance(self):
        report, built = scope_fixture()
        fetch.scope(report, built)
        for key in ("runtime_qualified", "full_runtime_consumer_matrix_qualified", "default_profile_changed",
                    "prior_guest_credit_transferred", "historical_reports_rewritten", "execve_qualified",
                    "initial_frame_release_qualified", "general_recovery_or_smp_claimed"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "scope"):
                fetch.scope(dict(report, **{key: True}), built)
        changed = copy.deepcopy(report)
        changed["results"].pop()
        with self.assertRaisesRegex(ValueError, "inventory"):
            fetch.scope(changed, built)

    def test_wrong_counts_phase_or_user_entry_refused(self):
        report, built = scope_fixture()
        for key, value in (("real_stat_calls", 8), ("real_read_calls", 10), ("new_native_compiler_executions", 1),
                           ("new_boot_assembler_executions", 1), ("user_program_assembler_executions", 5)):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "totals"):
                fetch.scope(dict(report, **{key: value}), built)
        for change in (lambda r: r["native_exec_fetch"].update(parser_calls=2),
                       lambda r: r["native_import_prepare"].update(final_phase=7),
                       lambda r: r.update(actual_native_entry_from_disk=True),
                       lambda r: r.update(full_device_snapshot_bytes_compared=4096)):
            changed = copy.deepcopy(report)
            change(changed["results"][0]["result"]["observations"])
            with self.assertRaisesRegex(ValueError, "observations"):
                fetch.scope(changed, built)

    def test_cli_requires_complete_campaign_and_exact_roles(self):
        for argv in (["--runtime-r", "/runtime/report.json"], ["--smoke"], ["--case", "exec-fetch-pc-missing-init"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parser().parse_args(argv)


if __name__ == "__main__":
    unittest.main(verbosity=2)
