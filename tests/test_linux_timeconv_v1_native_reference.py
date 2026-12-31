#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic saved-file contracts for the additive timeconv C builder.

No test invokes build(), command(), a compiler, decoder, library or target.
Temporary reports contain handmade receipts and uncompiled marker files.
Original provenance and ELF inspection are explicit test doubles; these files
are NOT a native campaign. The twelve frozen provenance and nineteen model tests are not repeated.
"""
from __future__ import annotations
import copy
import ctypes as C
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import linux_timeconv_v1_native_reference as reference

ORIGINAL_FLAGS = (
    "-std=gnu11", "-m64", "-O2", "-fPIC", "-shared", "-fvisibility=hidden",
    "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables",
    "-fno-asynchronous-unwind-tables", "-fno-strict-aliasing",
    "-fno-strict-overflow", "-nostdinc", "-nostdlib",
    "-Wl,--no-undefined", "-Wl,--build-id=none",
)
ADDITIONAL_FLAGS = (
    "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-ident", "-fno-inline",
    "-fno-semantic-interposition", "-frandom-seed=heptakernel-timeconv-reference-v1",
    "-Wl,-z,noexecstack", "-Wl,-soname,libheptakernel-timeconv-reference-v1.so", "-MD",
    "-Wl,-z,separate-code", "-Wl,--rosegment",
)
EXPECTED_EXPORTS = ("oracle_time64_to_tm",)
EXPECTED_SIGNATURES = {
    "oracle_time64_to_tm": {
        "parameters": ["signed-long-long64", "signed-int32", "mutable-void-pointer"],
        "result": "void"},
}


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class NativeReferenceContractTests(unittest.TestCase):
    def patch(self, owner, name, **kwargs):
        patcher = mock.patch.object(owner, name, **kwargs)
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def setUp(self):
        forbidden = (
            (reference, "build"), (reference, "command"), (subprocess, "Popen"),
            (C, "CDLL"), (C, "PyDLL"), (C, "string_at"), (C, "memmove"),
            (reference.audit, "deny_subject_execution"),
            (reference.processes, "wait_without_reaping"),
            (reference.processes, "stop_process_group"),
        )
        for owner, name in forbidden:
            self.patch(owner, name, side_effect=AssertionError(
                "Synthetic saved-file tests must not execute a process/subject: " + name))
        temporary = tempfile.TemporaryDirectory(prefix="synthetic-timeconv-C-contract-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.source_root = self.base / "synthetic-source"
        self.output = self.base / "synthetic-saved-reference"
        self.tools = self.base / "synthetic-tools-never-executed"
        for directory in (self.source_root, self.output, self.tools, self.output / "temporary"):
            directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.patch(reference, "ROOT", new=self.source_root)
        self.tu = self.output / "timeconv-reference.c"
        self.tu_bytes = b"/* SYNTHETIC TU: NEVER PREPROCESSED OR COMPILED. */\n"
        self.tu.write_bytes(self.tu_bytes)
        self.tu.chmod(0o644)
        self.logical_source = "tests/synthetic_contract_input.py"
        self.live = self.source_root / self.logical_source
        self.live.parent.mkdir(parents=True)
        self.live.write_bytes(b"# SYNTHETIC SOURCE IDENTITY FIXTURE\n")
        self.live.chmod(0o644)
        self.copied = self.output / "inputs" / self.logical_source
        self.copied.parent.mkdir(parents=True)
        self.copied.write_bytes(self.live.read_bytes())
        self.copied.chmod(0o644)
        (self.output / "SYNTHETIC-NOT-A-CAMPAIGN.txt").write_text(
            "Handmade unit fixture; provenance and ELF gates are mocked.\n", encoding="utf-8")
        self.source_check = {
            "status": "SYNTHETIC_PROVENANCE_TEST_DOUBLE",
            "translation_unit": {"bytes": len(self.tu_bytes),
                                 "sha256": hashlib.sha256(self.tu_bytes).hexdigest()},
        }
        self.patch(reference.original, "check", side_effect=lambda: copy.deepcopy(self.source_check))
        self.original_reference_source_function = reference.reference_source
        self.patch(reference, "reference_source", return_value=self.tu_bytes)
        self.original_source_manifest_function = reference.source_manifest
        self.patch(reference, "source_manifest", side_effect=self.fixture_source_manifest)
        self.original_elf_identity_function = reference.elf_identity
        self.elf_spy = self.patch(reference, "elf_identity", side_effect=self.fixture_elf_identity)
        self.compiler = self.tools / "gcc-synthetic"
        self.compiler.write_bytes(b"SYNTHETIC COMPILER IDENTITY; NOT AN EXECUTABLE PROGRAM\n")
        self.compiler.chmod(0o755)
        self.helpers = {}
        for role in reference.TOOL_ROLES:
            helper = self.tools / ("helper-" + role)
            helper.write_bytes(("SYNTHETIC TOOL IDENTITY ONLY: " + role + "\n").encode())
            helper.chmod(0o755)
            self.helpers[role] = helper
        self.environment = reference.common.environment(self.output)
        for index in (1, 2):
            (self.output / f"reference-{index}.d").write_text(
                "reference.so: " + str(self.tu) + "\n", encoding="utf-8")
            library = self.output / f"reference-{index}.so"
            library.write_bytes(b"SYNTHETIC UNCOMPILED ELF TEST DOUBLE\n")
            library.chmod(0o755)
        commands = []
        planned = [("compiler-version", [str(self.compiler), "--version"], False)]
        planned += [("locate-" + role, [str(self.compiler), "-print-prog-name=" + role], False)
                    for role in reference.TOOL_ROLES]
        planned += [("compile-" + str(index),
                     reference.compile_argv(self.compiler, self.output, index), True)
                    for index in (1, 2)]
        for number, (label, argv, compilation) in enumerate(planned):
            if label == "compiler-version":
                stdout = b"gcc (SYNTHETIC UNIT FIXTURE; NOT EXECUTED)\n"
            elif label.startswith("locate-"):
                stdout = (str(self.helpers[label[len("locate-"):]]) + "\n").encode()
            else:
                stdout = b""
            (self.output / (label + ".stdout")).write_bytes(stdout)
            (self.output / (label + ".stderr")).write_bytes(b"")
            row = {
                "label": label, "argv": argv, "cwd": str(self.output),
                "environment": copy.deepcopy(self.environment), "timeout_seconds": 60,
                "start_new_session": True, "stdin": "DEVNULL",
                "started": True, "popen_attempted": True,
                # Synthetic positive numbers, NOT actual observed PIDs.
                "pid": 91000 + number, "compilation": compilation, "exit": 0,
                "terminal_observed": True, "process_group_stopped": True, "error": None,
                "cleanup_events": [{"attempt": 1, "stopped": True, "error": None}],
                "signal_events": [], "pending_signals_at_cutoff": [], "elapsed_ns": 1000 + number,
                "stdout": reference.identity(self.output / (label + ".stdout")),
                "stderr": reference.identity(self.output / (label + ".stderr")), "status": "PASS",
            }
            commands.append(row)
            write_json(self.output / (label + ".process.json"), row)
        libraries = [self.fixture_elf_identity(self.output / f"reference-{index}.so")
                     for index in (1, 2)]
        self.report = {
            "schema": reference.SCHEMA, "status": "BUILT", "output": str(self.output),
            "commands": commands, "source_inputs": self.fixture_source_manifest(),
            "source_check": copy.deepcopy(self.source_check), "source": reference.identity(self.tu),
            "environment": copy.deepcopy(self.environment),
            "compiler": reference.tool_identity(self.compiler),
            "toolchain": {role: reference.tool_identity(path) for role, path in self.helpers.items()},
            "exports": list(EXPECTED_EXPORTS), "signatures": copy.deepcopy(EXPECTED_SIGNATURES),
            "configuration": reference.profile(),
            "compiler_driver_process_attempts": 7, "compiler_driver_processes_started": 7,
            "original_c_compiler_attempts": 2, "original_c_compilations": 2,
            "original_c_calls": 0, "hia_calls": 0, "library_loads": 0, "guest_executions": 0,
            "actual_C_dependency_gate_passed": True, "actual_ELF_gate_passed": True,
            "default_runtime_adopted": False, "full_linux_acceptance": "HOLD",
            "libraries": libraries, "library": libraries[0]["file"],
            "dependencies": [reference.common.dependency_binding(
                self.output / f"reference-{index}.d", self.tu, self.output) for index in (1, 2)],
            "output_files": reference.common.artifacts(self.output),
        }
        self.report_path = self.output / "report.json"
        write_json(self.report_path, self.report)
        self.elf_spy.reset_mock()

    def fixture_source_manifest(self):
        return {self.logical_source: {**reference.identity(self.live), "mode": reference.mode(self.live)}}

    def fixture_elf_identity(self, path):
        raw = Path(path).read_bytes()
        return {
            "file": reference.identity(path),
            "exports": {name: {"address": 0x1000 + index * 16, "bytes": 8,
                               "sha256": hashlib.sha256(raw + bytes([index])).hexdigest()}
                        for index, name in enumerate(EXPECTED_EXPORTS)},
            "text_bytes": len(raw), "text_sha256": hashlib.sha256(raw).hexdigest(),
            "undefined_symbols": [], "needed_libraries": [],
            "original_ELF_gate": "SYNTHETIC ELF TEST DOUBLE, NOT ACTUAL INSPECTION EVIDENCE",
        }

    def save_report(self, report, *, refresh_inventory=False):
        if refresh_inventory:
            report["output_files"] = reference.common.artifacts(self.output)
        write_json(self.report_path, report)

    def save_process(self, row):
        write_json(self.output / (row["label"] + ".process.json"), row)

    def refresh_stream(self, report, command_index, stream, raw):
        row = report["commands"][command_index]
        path = self.output / (row["label"] + "." + stream)
        path.write_bytes(raw)
        row[stream] = reference.identity(path)
        self.save_process(row)
        report["output_files"] = reference.common.artifacts(self.output)

    def verify(self, report=None, *, refresh_inventory=False):
        if report is None and refresh_inventory:
            report = copy.deepcopy(self.report)
        if report is not None:
            self.save_report(report, refresh_inventory=refresh_inventory)
        return reference.verify(self.report_path)

    def reject(self, report=None, *, refresh_inventory=False):
        with self.assertRaises((ValueError, KeyError, TypeError)):
            self.verify(report, refresh_inventory=refresh_inventory)

    def test_required_flags_are_exact_and_keep_original_visibility(self):
        self.assertEqual(tuple(reference.FLAGS), ORIGINAL_FLAGS + ADDITIONAL_FLAGS)
        self.assertEqual(len(reference.FLAGS), len(set(reference.FLAGS)))
        self.assertEqual(reference.profile()["compile_flags"], list(ORIGINAL_FLAGS + ADDITIONAL_FLAGS))
        self.assertEqual(reference.profile()["export_visibility"], "hidden except oracle_time64_to_tm")

    def test_two_compile_argv_bind_one_exact_tu_and_distinct_outputs(self):
        source = str(self.output / "timeconv-reference.c")
        for index in (1, 2):
            expected = [
                str(self.compiler), *(ORIGINAL_FLAGS + ADDITIONAL_FLAGS),
                "-MF", str(self.output / f"reference-{index}.d"), "-MT", "reference.so",
                "-o", str(self.output / f"reference-{index}.so"), source,
            ]
            self.assertEqual(reference.compile_argv(self.compiler, self.output, index), expected)
        self.assertNotEqual(reference.compile_argv(self.compiler, self.output, 1),
                            reference.compile_argv(self.compiler, self.output, 2))

    def test_true_signatures_and_original_struct_profile(self):
        self.assertEqual(tuple(reference.EXPORTS), EXPECTED_EXPORTS)
        self.assertEqual(reference.c_signatures(), EXPECTED_SIGNATURES)
        profile = reference.profile()
        for name, expected in {
            "original_files": 18, "original_source_bytes": 50184,
            "original_regions": 21, "original_region_bytes": 4365,
            "original_C_translation_unit_bytes": 8094, "original_notice_bytes": 1238,
            "original_tm_bytes": 40, "original_tm_alignment": 8,
            "time64_t_type": "signed long long", "offset_type": "signed int32",
            "original_result": "void", "physical_C_arguments": 3,
            "original_tm_fields": [["tm_sec", 0, 4], ["tm_min", 4, 4],
                                   ["tm_hour", 8, 4], ["tm_mday", 12, 4],
                                   ["tm_mon", 16, 4], ["tm_year", 24, 8],
                                   ["tm_wday", 32, 4], ["tm_yday", 36, 4]],
            "original_tm_padding": [[20, 24]],
        }.items():
            self.assertEqual(profile[name], expected)
        self.assertEqual(set(reference.TOOL_ROLES), {"as", "cc1", "collect2", "ld"})
        self.assertEqual(len(reference.TOOL_ROLES), 4)

    def test_exact_tu_reader_binds_complete_original_identity_without_executing_it(self):
        marker = b"SYNTHETIC ORIGINAL-TU READER RETURN; NO C EXECUTION\n"
        expected = {
            "bytes": 8094,
            "sha256": "ace605d002d091330450ec4eda493acfc9eb546d9cce31324c951430e5d3ae4d",
            "git_blob": "38be296420f484b63147836155d803552603a697",
            "mode": 0o644,
        }
        with mock.patch.object(reference.original, "_file", return_value=marker) as read:
            self.assertEqual(self.original_reference_source_function(), marker)
            read.assert_called_once_with(self.source_root / reference.original.SOURCE, expected)

    def test_source_closure_explicitly_retains_process_helper_and_contract_test(self):
        names = (
            "tests/shared-reference-helper.py", "tests/locked-original.c",
            "tests/linux_timeconv_v1_native_reference.py",
            "tests/linux_ucs2_v1_replay_audit.py", "tools/runtime_build_processes.py",
            "tests/test_linux_timeconv_v1_native_reference.py",
        )
        paths = [self.source_root / name for name in names]
        for index, path in enumerate(paths):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("# SYNTHETIC CLOSURE ITEM " + str(index) + "\n").encode())
            path.chmod(0o640 if index == 4 else 0o644)
        with mock.patch.object(reference.common, "source_paths", return_value=[paths[0]]), \
                mock.patch.object(reference.original, "source_paths", return_value=[names[1]]), \
                mock.patch.object(reference, "__file__", str(paths[2])), \
                mock.patch.object(reference.audit, "__file__", str(paths[3])), \
                mock.patch.object(reference.processes, "__file__", str(paths[4])):
            actual = reference.source_paths()
            self.assertEqual(actual, sorted(paths))
            self.assertEqual(len(actual), len(set(actual)))
            manifest = self.original_source_manifest_function()
            self.assertEqual(set(manifest), set(names))
            for name, path in zip(names, paths, strict=True):
                self.assertEqual(manifest[name], {
                    **reference.identity(path), "mode": reference.mode(path)})
            self.assertEqual(manifest[names[4]]["mode"], 0o640)

    def test_positive_synthetic_saved_report_checks_all_seven_commands(self):
        result = self.verify()
        self.assertEqual(result, self.report)
        self.assertEqual(len(result["commands"]), 7)
        self.assertEqual([row["label"] for row in result["commands"]],
                         ["compiler-version", *("locate-" + role for role in reference.TOOL_ROLES),
                          "compile-1", "compile-2"])
        self.assertEqual([row["compilation"] for row in result["commands"]],
                         [False] * 5 + [True, True])
        self.assertEqual(self.elf_spy.call_args_list, [
            mock.call(self.output / "reference-1.so"),
            mock.call(self.output / "reference-2.so"),
        ])
        for counter in ("original_c_calls", "hia_calls", "library_loads", "guest_executions"):
            self.assertEqual(result[counter], 0)

    def test_configuration_and_each_command_keep_all_required_flags(self):
        bad = copy.deepcopy(self.report)
        bad["configuration"]["compile_flags"].remove("-fvisibility=hidden")
        self.reject(bad)
        for index in (5, 6):
            bad = copy.deepcopy(self.report)
            bad["commands"][index]["argv"].remove("-nostdlib")
            self.save_process(bad["commands"][index])
            self.reject(bad, refresh_inventory=True)
            self.save_process(self.report["commands"][index])

    def test_second_compilation_cannot_substitute_a_byte_equal_tu_path(self):
        other = self.output / "substituted-source.c"
        other.write_bytes(self.tu.read_bytes())
        bad = copy.deepcopy(self.report)
        bad["commands"][6]["argv"][-1] = str(other)
        self.save_process(bad["commands"][6])
        self.reject(bad, refresh_inventory=True)

    def test_original_void_signed_arguments_and_exact_export_inventory_are_required(self):
        replacements = (
            ("result", "unsigned-long-long64"),
            ("seconds", "unsigned-long-long64"),
            ("offset", "unsigned-int32"),
            ("offset", "signed-long-long64"),
            ("pointer", "const-void-pointer"),
            ("exports", ["oracle_time64_to_tm", "time64_to_tm"]),
            ("exports", []),
        )
        for change, value in replacements:
            bad = copy.deepcopy(self.report)
            signature = bad["signatures"]["oracle_time64_to_tm"]
            if change == "result":
                signature["result"] = value
            elif change in ("seconds", "offset", "pointer"):
                signature["parameters"][{"seconds": 0, "offset": 1, "pointer": 2}[change]] = value
            else:
                bad["exports"] = value
            self.reject(bad)

    def test_command_inventory_order_and_positive_pid_are_bound(self):
        bad = copy.deepcopy(self.report)
        bad["commands"] = bad["commands"][:-1]
        self.reject(bad)
        bad = copy.deepcopy(self.report)
        bad["commands"][0], bad["commands"][1] = bad["commands"][1], bad["commands"][0]
        self.reject(bad)
        for value in (0, -1, False, None, 91000.0):
            bad = copy.deepcopy(self.report)
            bad["commands"][0]["pid"] = value
            self.save_process(bad["commands"][0])
            self.reject(bad, refresh_inventory=True)
        self.save_process(self.report["commands"][0])

    def test_process_terminal_and_launch_policies_cannot_be_weakened(self):
        fields = {
            "started": False, "popen_attempted": False, "terminal_observed": False,
            "process_group_stopped": False, "status": "RUNNING", "exit": False,
            "error": "synthetic retained failure", "start_new_session": False,
            "stdin": "INHERITED", "timeout_seconds": 60.0, "elapsed_ns": True,
        }
        for key, value in fields.items():
            bad = copy.deepcopy(self.report)
            bad["commands"][5][key] = value
            self.save_process(bad["commands"][5])
            self.reject(bad, refresh_inventory=True)
        self.save_process(self.report["commands"][5])

    def test_cleanup_and_received_or_pending_signals_prevent_built_adoption(self):
        for key, value in (
                ("cleanup_events", [{"attempt": 1, "stopped": False, "error": "failure"},
                                    {"attempt": 2, "stopped": True, "error": None}]),
                ("signal_events", [{"signal": 15, "phase": "wait", "monotonic_ns": 20}]),
                ("pending_signals_at_cutoff", [15])):
            bad = copy.deepcopy(self.report)
            bad["commands"][6][key] = value
            self.save_process(bad["commands"][6])
            self.reject(bad, refresh_inventory=True)
        self.save_process(self.report["commands"][6])

    def test_independent_process_receipt_and_entire_capture_bytes_are_bound(self):
        changed = copy.deepcopy(self.report["commands"][1])
        changed["elapsed_ns"] += 1
        self.save_process(changed)
        self.reject()
        self.save_process(self.report["commands"][1])
        (self.output / "compiler-version.stdout").write_bytes(b"gcc changed complete capture\n")
        self.reject()

    def test_diagnostics_fail_even_after_all_capture_and_inventory_ids_refresh(self):
        bad = copy.deepcopy(self.report)
        self.refresh_stream(bad, 5, "stderr", b"synthetic compiler diagnostic\n")
        self.reject(bad, refresh_inventory=True)

    def test_version_and_helper_resolution_fail_even_after_log_id_refresh(self):
        bad = copy.deepcopy(self.report)
        self.refresh_stream(bad, 0, "stdout", b"unknown synthetic compiler\n")
        self.reject(bad, refresh_inventory=True)
        original = self.report["commands"][0]
        (self.output / "compiler-version.stdout").write_bytes(
            b"gcc (SYNTHETIC UNIT FIXTURE; NOT EXECUTED)\n")
        self.save_process(original)
        bad = copy.deepcopy(self.report)
        first, second = list(reference.TOOL_ROLES)[:2]
        row_index = 1 + list(reference.TOOL_ROLES).index(first)
        self.refresh_stream(bad, row_index, "stdout", (str(self.helpers[second]) + "\n").encode())
        self.reject(bad, refresh_inventory=True)

    def test_exact_tu_and_each_source_copy_mode_are_bound(self):
        self.tu.write_bytes(self.tu_bytes + b"/* changed */\n")
        bad = copy.deepcopy(self.report)
        bad["source"] = reference.identity(self.tu)
        self.reject(bad, refresh_inventory=True)
        self.tu.write_bytes(self.tu_bytes)
        self.copied.write_bytes(b"# changed snapshot only\n")
        self.reject()
        self.copied.write_bytes(self.live.read_bytes())
        self.copied.chmod(0o600)
        self.reject()
        self.copied.chmod(0o644)
        self.live.write_bytes(b"# changed live source\n")
        self.copied.write_bytes(self.live.read_bytes())
        self.reject()

    def test_original_dependency_set_must_match_the_retained_tu(self):
        other = self.output / "extra-header.h"
        other.write_bytes(b"/* synthetic undeclared dependency */\n")
        (self.output / "reference-2.d").write_text(
            "reference.so: " + str(self.tu) + " " + str(other) + "\n", encoding="utf-8")
        self.reject(refresh_inventory=True)

    def test_two_full_outputs_must_match_after_per_library_ids_refresh(self):
        second = self.output / "reference-2.so"
        second.write_bytes(second.read_bytes() + b"DIFFERENT")
        bad = copy.deepcopy(self.report)
        bad["libraries"] = [self.fixture_elf_identity(self.output / f"reference-{i}.so")
                            for i in (1, 2)]
        bad["library"] = bad["libraries"][0]["file"]
        self.reject(bad, refresh_inventory=True)

    def test_scope_counters_require_exact_ints_and_no_target_execution(self):
        expected = {
            "original_c_compiler_attempts": 2, "original_c_compilations": 2,
            "compiler_driver_process_attempts": 7, "compiler_driver_processes_started": 7,
            "original_c_calls": 0, "hia_calls": 0, "library_loads": 0, "guest_executions": 0,
        }
        for key, value in expected.items():
            for bad_value in (float(value), value + 1, False):
                bad = copy.deepcopy(self.report)
                bad[key] = bad_value
                self.reject(bad)
        for key, value in (
                ("actual_C_dependency_gate_passed", 1), ("actual_ELF_gate_passed", False),
                ("default_runtime_adopted", True), ("full_linux_acceptance", "PASS")):
            bad = copy.deepcopy(self.report)
            bad[key] = value
            self.reject(bad)

    def test_added_output_and_report_location_are_not_silently_adopted(self):
        (self.output / "unbound-output.txt").write_bytes(b"new unbound synthetic artifact\n")
        self.reject()
        (self.output / "unbound-output.txt").unlink()
        other_report = self.output / "different-report.json"
        write_json(other_report, self.report)
        with self.assertRaises(ValueError):
            reference.verify(other_report)

    def test_tool_bytes_and_mode_are_part_of_saved_reference_identity(self):
        self.compiler.write_bytes(self.compiler.read_bytes() + b"changed")
        self.reject()
        self.compiler.write_bytes(b"SYNTHETIC COMPILER IDENTITY; NOT AN EXECUTABLE PROGRAM\n")
        first = next(iter(self.helpers.values()))
        first.chmod(0o700)
        self.reject()

    def test_elf_wrapper_spans_use_the_original_gate_and_complete_text(self):
        # This is only a parsed-structure test double, not ELF parsing or loading.
        payload = bytes(range(64))
        parsed = {
            "sections": {".text": {"address": 0x1000, "data": payload}},
            "symbols": {name: {"value": 0x1000 + index * 8, "size": 4}
                        for index, name in enumerate(EXPECTED_EXPORTS)},
        }
        library = self.output / "reference-1.so"
        with mock.patch.object(reference.common.native, "inspect_oracle_library",
                               return_value=parsed) as inspection:
            result = self.original_elf_identity_function(library)
            inspection.assert_called_once_with(library, reference.EXPORTS)
        self.assertEqual(result["text_bytes"], len(payload))
        self.assertEqual(result["text_sha256"], hashlib.sha256(payload).hexdigest())
        for index, name in enumerate(EXPECTED_EXPORTS):
            self.assertEqual(result["exports"][name], {
                "address": 0x1000 + index * 8, "bytes": 4,
                "sha256": hashlib.sha256(payload[index * 8:index * 8 + 4]).hexdigest()})
        for value, size in ((0x0FFF, 4), (0x1000, 0), (0x103F, 2)):
            invalid = copy.deepcopy(parsed)
            invalid["symbols"][EXPECTED_EXPORTS[0]] = {"value": value, "size": size}
            with mock.patch.object(reference.common.native, "inspect_oracle_library",
                                   return_value=invalid):
                with self.assertRaises(ValueError):
                    self.original_elf_identity_function(library)


if __name__ == "__main__":
    unittest.main(verbosity=2)
