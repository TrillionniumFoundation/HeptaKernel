#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit runtime102 and original-observer roles for the baseline guest matrix.

The saved native build keeps its original source root.  The new matrix driver
may live in another checkout, but must not silently rebind that build's Python
modules to the new tree or present its 102-object report to the old verifier.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-fault-controls-matrix-selection.v1"
RUNTIME_SCHEMA = "heptakernel.disk-init-fault-controls-runtime.v1"
BUILDER = "tools/build_disk_init_fault_controls_runtime.py"
COMMON = "tools/build_disk_init_device_prepare_string_v1_runtime.py"
MATRIX = "tests/test_guest_disk_init_device_prepare_string_v1.py"
GROUPS = ("writable", "readonly", "process", "timer")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Repeated JSON member: " + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError("Nonfinite JSON value: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def read_receipt(row):
    require(type(row) is dict and set(row) == {"path", "bytes", "sha256"},
            "File receipt inventory differs")
    path = Path(row["path"]).resolve(strict=True)
    raw = path.read_bytes()
    actual = dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    require(actual == row, "File receipt changed: " + row["path"])
    return raw


def built_scope(built):
    require(built["schema"] == RUNTIME_SCHEMA and built["status"] == "BUILT",
            "Expected the actual runtime102 build report")
    require(built["runtime_qualified"] is False and built["default_profile_changed"] is False and
            built["full_linux_acceptance"] == "HOLD" and
            type(built["native_linked_object_count"]) is int and built["native_linked_object_count"] == 102 and
            type(built["guest_executions"]) is int and built["guest_executions"] == 0 and
            type(built["privileged_host_calls"]) is int and built["privileged_host_calls"] == 0 and
            built["original101_verifier_completed"] is True,
            "Runtime102 build scope differs")


def source_role(built, relative):
    """Resolve exactly one retained implementation, then compare actual bytes."""
    suffix = "/" + relative
    rows = [row for row in built["source_inputs"].values()
            if type(row) is dict and str(row.get("path", "")).endswith(suffix)]
    require(len(rows) == 1, "Missing or ambiguous retained source role: " + relative)
    raw = read_receipt(rows[0])
    require(raw == (ROOT / relative).read_bytes(),
            "Retained source differs from this adapter's implementation: " + relative)
    return rows[0]


def load_module(name, path):
    path = Path(path).resolve(strict=True)
    if name in sys.modules:
        module = sys.modules[name]
        require(Path(module.__file__).resolve() == path,
                "An imported module already belongs to another source role: " + name)
        return module
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, "Cannot load source role: " + name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[name]
        raise
    return module


def select(report_path):
    """Verify the candidate in its retained tree, then bind the original consumers."""
    report_path = Path(report_path).resolve(strict=True)
    before = identity(report_path)
    built = strict_json(read_receipt(before))
    built_scope(built)
    builder = source_role(built, BUILDER)
    common = source_role(built, COMMON)
    native_root = Path(builder["path"]).parents[1]
    require(Path(common["path"]).parents[1] == native_root,
            "Candidate builders come from different source roots")
    sys.path[:0] = [str(native_root / "tools"), str(native_root / "tests")]
    load_module("build_disk_init_device_prepare_string_v1_runtime", common["path"])
    candidate = load_module("_fault_controls_matrix_selected_builder", builder["path"])
    require(candidate.verify(report_path, rerun_stack=True, rerun_baseline=True) == built,
            "Candidate verifier returned another runtime")
    require(identity(report_path) == before, "Candidate report changed during selection")
    matrix = load_module("_fault_controls_matrix_original_campaign", ROOT / MATRIX)
    matrix.configure(built)
    require(matrix.support.runtime is candidate.runtime and
            matrix.legacy.support is matrix.support and
            matrix.process_observer.support is matrix.support and
            matrix.timer_observer.support is matrix.support,
            "Guest consumers refer to different runtime observers")
    original_root = candidate.BASELINE_ROOT
    modules = {
        "baseline_verifier": (candidate.runtime, "tools/build_disk_init_runtime.py"),
        "ordinary_observer": (matrix.legacy, "tests/test_disk_init_runtime.py"),
        "guest_support": (matrix.support, "tests/disk_init_runtime_support.py"),
        "process_observer": (matrix.process_observer, "tests/test_disk_init_process.py"),
        "timer_observer": (matrix.timer_observer, "tests/test_disk_init_timer.py"),
        "disk_fixture": (matrix.fixture_tools, "tests/ext2_fixture_support.py"),
    }
    roles = {"candidate_verifier": builder, "candidate_builder_support": common,
             "matrix_observer": identity(ROOT / MATRIX),
             "selection_adapter": identity(__file__),
             "qmp_reader": identity(matrix.qmp_binding.__file__)}
    for name, (module, relative) in modules.items():
        require(Path(module.__file__).resolve() == (original_root / relative).resolve(),
                "Original observer source role changed: " + name)
        roles[name] = identity(module.__file__)
    require(roles["baseline_verifier"] == built["baseline"]["verifier"],
            "Original verifier receipt differs")
    baseline = strict_json(read_receipt(built["baseline"]["report"]))
    require(baseline["schema"] == "heptakernel.disk-init-runtime-build.v1" and
            baseline["native_linked_object_count"] == 101 and
            baseline["executable"]["image"] != built["executable"]["image"],
            "Original baseline and candidate image roles are not distinct")
    binding = dict(schema=SCHEMA, runtime_report=before,
        baseline_report=built["baseline"]["report"], runtime_image=built["executable"]["image"],
        source_roles=roles, candidate_native_objects=102, baseline_native_objects=101,
        original_verifier_used_on_candidate=False, validator_functions_replaced=False,
        historical_reports_rewritten=False, prior_guest_credit_transferred=False)
    return candidate, matrix, built, binding


def selected_cases(matrix, *, names=None, groups=None, smoke=False):
    require(sum(bool(value) for value in (names, groups, smoke)) <= 1,
            "Choose smoke, case names or groups")
    selected = ["readonly-pc-a"] if smoke else names
    if groups is not None:
        require(type(groups) is list and bool(groups) and len(groups) == len(set(groups)) and
                set(groups) <= set(GROUPS), "Unknown, empty or repeated group selection")
        selected = [row["name"] for row in matrix.cases() if row["group"] in groups]
    return selected, matrix.cases(selected)


def source_inputs(candidate, matrix, built, runner):
    sources = dict(built["source_inputs"])
    for path in matrix.legacy.source_paths():
        sources[str(path)] = identity(path)
    for path in (runner, __file__, matrix.__file__, matrix.qmp_binding.__file__):
        path = Path(path).resolve()
        sources[str(path)] = identity(path)
    return dict(sorted(sources.items()))


def scope(report, built, matrix):
    """No subset or historical candidate can acquire whole-runtime credit."""
    built_scope(built)
    require(report["runtime_image"] == built["executable"]["image"] and
            report["default_profile_changed"] is False and report["runtime_qualified"] is False and
            report["full_linux_acceptance"] == "HOLD" and
            report["full_runtime_consumer_matrix_qualified"] is False and
            report["prior_guest_credit_transferred"] is False and
            report["validator_functions_replaced"] is False and
            report["historical_reports_rewritten"] is False and
            type(report["privileged_host_calls"]) is int and report["privileged_host_calls"] == 0 and
            type(report["candidate_native_objects"]) is int and report["candidate_native_objects"] == 102,
            "Candidate matrix scope differs")
    expected = matrix.cases(report["selected_cases"])
    require([row["case"] for row in report["results"]] == expected,
            "Guest case inventory differs")
    counts = [matrix.execution_counts(row["case"], row["result"]) for row in report["results"]]
    wanted = dict(boots=len(expected), actual_syscalls=sum(row[0] for row in counts),
                  completed_returns=sum(row[1] for row in counts))
    require(all(type(report[name]) is int and report[name] == value for name, value in wanted.items()),
            "Guest execution totals differ")
    groups = {name: sum(row["group"] == name for row in expected) for name in GROUPS}
    require(report["case_groups"] == groups and
            report["full_baseline34_matrix_qualified"] is (expected == matrix.cases()),
            "Filtered case selection was promoted")
    if report["full_baseline34_matrix_qualified"]:
        require(tuple(wanted.values()) == (34, 1074, 1068) and
                groups == dict(writable=12, readonly=12, process=6, timer=4),
                "Complete baseline34 matrix differs")
    return expected
