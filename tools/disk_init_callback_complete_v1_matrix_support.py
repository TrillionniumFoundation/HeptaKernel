#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Select the real callback103 image and the unchanged baseline34 consumers."""
from __future__ import annotations

from pathlib import Path
import math
import sys

import disk_init_fault_controls_matrix_support as retained

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.callback-complete-v1-matrix-selection.v1"
RUNTIME_SCHEMA = "heptakernel.callback-complete-v1-image.v1"
BUILDER = "tools/build_disk_init_callback_complete_v1.py"
COMMON = "tools/build_disk_init_device_prepare_string_v1_runtime.py"
MATRIX = "tests/test_guest_disk_init_device_prepare_string_v1.py"
GROUPS = retained.GROUPS
QEMU_LAUNCHER_SHA256 = "ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6"
QEMU_BINARY_SHA256 = "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
require, identity, read_receipt = retained.require, retained.identity, retained.read_receipt
strict_json, selected_cases = retained.strict_json, retained.selected_cases


def built_scope(built):
    require(built["schema"] == RUNTIME_SCHEMA and built["status"] == "BUILT" and
        built["native_linked_object_count"] == 103 and built["retained_native_objects"] == 102 and
        built["appended_native_objects"] == 1 and built["external_native_call_sites"] == 130,
        "Expected the actual complete-callback103 build")
    require(built["runtime_qualified"] is built["default_profile_changed"] is False and
        built["full_linux_acceptance"] == "HOLD" and built["guest_executions"] ==
        built["new_native_host_executions"] == built["new_compiler_executions"] == 0,
        "Callback build scope changed")


def select(report_path):
    report_path = Path(report_path).resolve(strict=True)
    before = identity(report_path)
    built = strict_json(read_receipt(before))
    built_scope(built)
    rows = [row for row in built["source_inputs"].values() if row["path"].endswith("/" + BUILDER)]
    require(len(rows) == 1, "Retained callback verifier is not unique")
    builder = rows[0]
    read_receipt(builder)
    native_root = Path(builder["path"]).parents[1]
    common_path = str(native_root / COMMON)
    require(common_path in built["source_inputs"], "Callback verifier support is not retained")
    common = built["source_inputs"][common_path]
    read_receipt(common)
    sys.path[:0] = [str(native_root / "tools"), str(native_root / "tests")]
    retained.load_module("build_disk_init_device_prepare_string_v1_runtime", common["path"])
    candidate = retained.load_module("_callback_complete_matrix_selected_builder", builder["path"])
    require(candidate.verify(report_path) == built and identity(report_path) == before,
            "Real callback verifier returned a different image")
    parent = strict_json(read_receipt(built["baseline"]["report"]))
    require(parent["schema"] == "heptakernel.disk-init-fault-controls-runtime.v1" and
            parent["native_linked_object_count"] == 102, "Actual parent102 report differs")
    matrix = retained.load_module("_callback_complete_matrix_original_campaign", ROOT / MATRIX)
    # This original configure function selects only the original101 observer
    # modules from the unchanged parent102 report. The actual executions below
    # receive the separate, fully verified callback103 report without rewriting it.
    matrix.configure(parent)
    require(matrix.support.runtime is candidate.runtime and matrix.legacy.support is matrix.support and
            matrix.process_observer.support is matrix.support and matrix.timer_observer.support is matrix.support,
            "Baseline34 consumers disagree about their original observer modules")
    original_root = candidate.runtime.ROOT
    modules = {
        "baseline_verifier": (candidate.runtime, "tools/build_disk_init_runtime.py"),
        "ordinary_observer": (matrix.legacy, "tests/test_disk_init_runtime.py"),
        "guest_support": (matrix.support, "tests/disk_init_runtime_support.py"),
        "process_observer": (matrix.process_observer, "tests/test_disk_init_process.py"),
        "timer_observer": (matrix.timer_observer, "tests/test_disk_init_timer.py"),
        "disk_fixture": (matrix.fixture_tools, "tests/ext2_fixture_support.py"),
    }
    roles = dict(candidate_verifier=builder, candidate_builder_support=common,
        parent_verifier=built["baseline"]["verifier"], matrix_observer=identity(ROOT / MATRIX),
        selection_adapter=identity(__file__), retained_selection_helpers=identity(retained.__file__),
        qmp_reader=identity(matrix.qmp_binding.__file__))
    for name, (module, relative) in modules.items():
        require(Path(module.__file__).resolve() == (original_root / relative).resolve(),
                "Original source role changed: " + name)
        roles[name] = identity(module.__file__)
    require(roles["baseline_verifier"] == parent["baseline"]["verifier"], "Original101 verifier receipt differs")
    baseline = strict_json(read_receipt(parent["baseline"]["report"]))
    require(baseline["schema"] == "heptakernel.disk-init-runtime-build.v1" and
        baseline["native_linked_object_count"] == 101 and
        len({baseline["executable"]["image"]["sha256"], parent["executable"]["image"]["sha256"],
             built["executable"]["image"]["sha256"]}) == 3,
        "Original101, parent102 and callback103 image roles are not distinct")
    binding = dict(schema=SCHEMA, runtime_report=before, parent_report=built["baseline"]["report"],
        baseline_report=parent["baseline"]["report"], runtime_image=built["executable"]["image"],
        source_roles=roles, candidate_native_objects=103, parent_native_objects=102, baseline_native_objects=101,
        original_verifier_used_on_candidate=False, validator_functions_replaced=False,
        historical_reports_rewritten=False, prior_guest_credit_transferred=False)
    return candidate, matrix, built, binding


def source_inputs(candidate, matrix, built, runner):
    sources = dict(built["source_inputs"])
    for path in matrix.legacy.source_paths():
        sources[str(path)] = identity(path)
    for path in (runner, __file__, retained.__file__, matrix.__file__, matrix.qmp_binding.__file__):
        path = Path(path).resolve()
        sources[str(path)] = identity(path)
    return dict(sorted(sources.items()))


def commands(report):
    output = Path(report["output"])
    rows = report["commands"]
    require(type(rows) is list and len(rows) == 1 and
            strict_json((output / "commands.json").read_bytes()) == rows,
            "Matrix command journal differs")
    row = rows[0]
    require(set(row) == {"label", "command", "cwd", "returncode", "timeout_seconds", "elapsed_seconds",
        "temporary_directory", "inherited_descriptors", "stdout", "stderr"} and
        row["label"] == "qemu-version" and row["command"] == [report["tools"]["qemu"]["path"], "--version"] and
        row["cwd"] == row["temporary_directory"] == str(output) and row["returncode"] == 0 and
        row["timeout_seconds"] == 900 and row["inherited_descriptors"] == [] and
        type(row["elapsed_seconds"]) in (int, float) and math.isfinite(row["elapsed_seconds"]) and
        row["elapsed_seconds"] >= 0, "Matrix version command attribution differs")
    for stream in ("stdout", "stderr"):
        require(row[stream]["path"] == str(output / ("qemu-version." + stream)), "Matrix log pathname differs")
    require(b"10.0.13" in read_receipt(row["stdout"]) and read_receipt(row["stderr"]) == b"",
            "Captured QEMU version output differs")


def qemu_pair(tools):
    launcher, binary = tools["qemu"], tools["qemu_binary"]
    require(launcher["sha256"] == QEMU_LAUNCHER_SHA256 and launcher["bytes"] == 1500 and
            binary["sha256"] == QEMU_BINARY_SHA256 and binary["bytes"] == 28994112,
            "Qualified QEMU launcher/binary pair differs")
    runtime = Path(launcher["path"]).parent
    require(Path(launcher["path"]).name == "run-qemu" and
            Path(binary["path"]) == runtime / "usr/bin/qemu-system-x86_64",
            "Pinned launcher does not select the recorded runtime binary")
    read_receipt(launcher)
    read_receipt(binary)
    return dict(qualified_launcher_and_binary_pinned=True, colocated_runtime_path_bound=True,
                launcher=launcher, binary=binary)


def scope(report, built, matrix):
    built_scope(built)
    require(report["runtime_image"] == built["executable"]["image"] and
        report["default_profile_changed"] is report["runtime_qualified"] is False and
        report["full_linux_acceptance"] == "HOLD" and report["full_runtime_consumer_matrix_qualified"] is False and
        report["prior_guest_credit_transferred"] is report["validator_functions_replaced"] is False and
        report["historical_reports_rewritten"] is False and
        report["original_guest_observers_unchanged"] is True and
        report["ordinary_process_timer_bodies_reused"] is True and
        report["internal_import_calls_directly_traced"] is False and
        type(report["privileged_host_calls"]) is int and report["privileged_host_calls"] == 0 and
        type(report["candidate_native_objects"]) is int and report["candidate_native_objects"] == 103,
        "Callback matrix scope changed")
    expected = matrix.cases(report["selected_cases"])
    require([row["case"] for row in report["results"]] == expected, "Guest case inventory changed")
    counts = [matrix.execution_counts(row["case"], row["result"]) for row in report["results"]]
    wanted = dict(boots=len(expected), actual_syscalls=sum(row[0] for row in counts),
                  completed_returns=sum(row[1] for row in counts))
    require(all(type(report[name]) is int and report[name] == value for name, value in wanted.items()),
            "Guest totals changed")
    groups = {name: sum(row["group"] == name for row in expected) for name in GROUPS}
    require(report["case_groups"] == groups and
            report["full_baseline34_matrix_qualified"] is (expected == matrix.cases()),
            "Filtered selection was promoted")
    if report["full_baseline34_matrix_qualified"]:
        require(tuple(wanted.values()) == (34, 1074, 1068) and
                groups == dict(writable=12, readonly=12, process=6, timer=4),
                "Full unchanged baseline34 matrix differs")
    return expected
