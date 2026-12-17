#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the complete original102 matrix and added NONBLOCK105 observations.

This checks existing reports and immutable execution artifacts. It performs no
new guest or host-history execution and does not change the default image.
"""
from __future__ import annotations
import json, os, re, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Complete NONBLOCK qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_disk_init_nonblock_runtime as guest
import test_disk_init_nonblock_pinned_history as exact
import test_disk_init_nonblock_dupfd_runtime as dupfd
import linux_ofd_nonblock_reference as reference
import check_disk_init_nonblock_saved_components as components
sha, identity = exact.sha, exact.identity
SCHEMA = "heptakernel.nonblock105-complete-default-matrix.v1"
PATHS = dict(
    runtime="build/disk-init-runtime/report.json",
    original102="build/disk-init-coordination-summary/report.json",
    binding="build/disk-init-nonblock-runtime105-binding/report.json",
    transport="build/disk-init-nonblock-runtime105-transport/report.json",
    guest="build/disk-init-nonblock-runtime105-guest/report.json",
    pinned="build/disk-init-nonblock-runtime105-pinned-history/report.json",
    dupfd="build/disk-init-nonblock-runtime105-dupfd/report.json",
    linux_reference="build/linux-ofd-nonblock-reference105/report.json")
SOURCE_PATHS = (
    "tools/check_disk_init_nonblock_full_qualification.py",
    "tools/check_disk_init_nonblock_default_receipts.py",
    "tools/check_disk_init_nonblock_saved_components.py",
    "tests/test_disk_init_nonblock_transport.py",
    ".github/workflows/native-hia-nonblock-default-matrix.yml",
    ".github/workflows/native-ext2-vfs-syscall.yml",
    "tests/test_disk_init_nonblock_pinned_history.py",
    "tests/test_disk_init_nonblock_dupfd_runtime.py",
    "tests/disk_init_nonblock_dupfd_runtime_support.py",
    "tests/linux_nonblock_pinned_history_reference.py",
    "tests/linux_reference/nonblock_history_supervisor.c")


def load_reports():
    paths = {key:(ROOT / name).resolve() for key,name in PATHS.items()}
    identities = {key:identity(path) for key,path in paths.items()}
    reports = {key:json.loads(path.read_bytes()) for key,path in paths.items()}
    return paths, identities, reports


def check_matrix_targets(matrix):
    workflow = (ROOT / ".github/workflows/native-ext2-vfs-syscall.yml").read_text()
    anchor = "      - name: Qualify actual boot memory admission and the standalone disk runtime\n"
    assert workflow.count(anchor) == 1
    block = workflow.split(anchor, 1)[1].split("      - name:", 1)[0]
    targets = []
    for line in block.splitlines():
        if line.strip().startswith("run_runtime_make "):
            targets.extend(word for word in line.split() if word.startswith("test-"))
    assert len(targets) == len(set(targets)) == 102
    assert targets[0] == "test-disk-init-runtime-cache"
    reported = matrix["requested_runtime_targets"]
    assert len(reported) == len(set(reported)) == matrix["runtime_target_count"] == 102
    assert set(reported) == set(targets)
    return dict(count=102, original_target_names=targets,
                cache_qualified_before_101_readers=True)


def check_frozen_runtime_logs(runtime_identity, built):
    cache = ROOT / "build/disk-init-runtime-cache-test"
    extra = ROOT / "build/nonblock-runtime-ci"
    target = os.readlink(ROOT / "build/disk-init-runtime/current")
    for path in (cache / "ci-current-before.txt", cache / "ci-current-after.txt",
                 extra / "current-before.txt", extra / "current-after.txt"):
        assert path.read_text() == target + "\n"
    expected = [(runtime_identity, "build/disk-init-runtime/report.json"),
                (built["executable"]["image"], "build/disk-init-runtime/kernel-multiboot.elf"),
                (built["executable"]["linked"], "build/disk-init-runtime/kernel.elf")]
    for path in (cache / "ci-runtime-before.sha256", extra / "runtime-before.sha256"):
        records = path.read_text().splitlines()
        assert len(records) == len(expected) == 3
        for line,(item,name) in zip(records, expected, strict=True):
            assert line == item["sha256"] + "  " + name
            assert identity(ROOT / name) == item
    names = [name + ": OK" for _,name in expected]
    for path in (cache / "ci-runtime-after-check.log", extra / "runtime-after-check.log",
                 extra / "original102-and-additional-runtime-check.log"):
        assert path.read_text().splitlines() == names
    return dict(published_revision=target, original102_and_additional_artifacts_identical=True)


def main():
    assert Path.cwd().resolve() == ROOT
    started = time.monotonic_ns()
    output = ROOT / "build/nonblock-default105-qualification"
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
        candidate_default105_qualified=False, default_runtime_replaced=False,
        full_hia_rewrite_complete=False, full_linux_acceptance="HOLD",
        new_guest_executions_during_readback=0, new_host_executions_during_readback=0)
    def save():
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    save()
    try:
        source_commit = os.environ["GITHUB_SHA"]
        assert re.fullmatch(r"[0-9a-f]{40}", source_commit)
        sources = {name:identity(ROOT / name) for name in SOURCE_PATHS}
        paths, identities, reports = load_reports()
        built = reports["runtime"]
        observed, verified_built, original_artifacts = exact.checked_guest(paths["guest"])
        assert built == verified_built and observed == reports["guest"]
        guest.require_candidate(built)
        matrix = reports["original102"]
        assert matrix["schema"] == "heptakernel.nonblock105-original102-runtime-ci-receipt.v1"
        assert matrix["status"] == "OBSERVED_AFTER_COMPLETE_RUNTIME_MATRIX"
        assert matrix["source_commit"] == source_commit
        assert matrix["actual_current_runtime_schema"] == built["schema"]
        assert matrix["actual_current_native_schema"] == built["native"]["schema"]
        assert matrix["build_report_sha256"] == identities["runtime"]["sha256"]
        assert matrix["receipt_checker"] == sources["tools/check_disk_init_nonblock_default_receipts.py"]
        assert matrix["original_receipt_workflow"] == sources[".github/workflows/native-ext2-vfs-syscall.yml"]
        assert matrix["original102_constraints_retained"] is True
        assert (matrix["original_assertion_statements"], matrix["exactly_mapped_original_assertions"],
                matrix["unchanged_original_assertions"]) == (1432, 44, 1388)
        assert (matrix["actual_current_native_objects"], matrix["actual_current_native_call_sites"],
                matrix["actual_current_native_export_targets"]) == (105, 43, 33)
        assert matrix["default105_qualified"] is matrix["additional_nonblock_gates_included"] is False
        assert matrix["full_linux_acceptance"] == "HOLD" and matrix["full_hia_rewrite_complete"] is False
        target_binding = check_matrix_targets(matrix)
        binding, transport = reports["binding"], reports["transport"]
        assert binding["schema"] == "heptakernel.disk-init-nonblock-runtime-binding-controls.v1"
        assert binding["status"] == "PASS"
        assert (binding["rejection_controls"], binding["preserved_full_TLS_GET_rejection_controls"],
                binding["nonblock_binding_and_graph_controls"]) == (223, 179, 44)
        assert (binding["native_object_count"], binding["native_call_count"],
                binding["native_export_count"]) == (105, 43, 33)
        assert binding["guest_executions"] == binding["changed_images_executed"] == 0
        assert transport["schema"] == "heptakernel.disk-init-nonblock-transport.v1"
        assert transport["status"] == "PASS"
        assert (transport["host_transport_calls"], transport["begin_refusal_cases"],
                transport["provider_return_cases"]) == (140, 14, 126)
        assert transport["explicit_callee_test_doubles"] is True
        assert transport["real_hia_owner_executions"] == transport["guest_executions"] == 0
        binding_readback = components.verify_binding(binding, built)
        transport_readback = components.verify_transport(transport, built)
        assert binding_readback["status"] == transport_readback["status"] == "VERIFIED"
        assert transport_readback["historical_command_log_identity_bound"] is True
        for row in (binding, transport, observed, reports["dupfd"]):
            assert row["runtime_report"] == identities["runtime"]
        assert observed["guest_boots"] == 4 and observed["actual_syscalls"] == 158
        assert observed["completed_returns"] == 154 and observed["real_terminal_syscalls"] == 4
        assert observed["full_intermediate_buffer_bytes"] == 4096 * 154
        assert observed["exact_return_register_bytes"] == 160 * 154
        assert observed["terminal_sidecar_bytes"] == 4 * 160
        assert observed["actual_Linux_host_history_syscalls"] == 158
        assert observed["linux_reference"] == identities["linux_reference"]
        linux = reports["linux_reference"]
        linux_readback = reference.verify_saved(linux)
        assert linux["status"] == "PASS" and linux["development_host_only"] is False
        assert linux["host_effects_match_pinned"] is True
        assert (linux["cases"], linux["pinned_linux_boots"], linux["host_tested_syscalls"],
                linux["pinned_tested_syscalls"]) == (604, 2, 1208, 2416)
        pinned = reports["pinned"]
        pinned_readback = exact.verify_saved(pinned)
        assert pinned["original_guest_report"] == identities["guest"]
        assert pinned["original_runtime_report"] == identities["runtime"]
        assert pinned["original_runtime_image"] == built["executable"]["image"]
        duplicate = reports["dupfd"]
        assert duplicate["schema"] == dupfd.SCHEMA and duplicate["status"] == "PASS"
        assert duplicate["nonblock_dupfd_guest_qualified"] is True
        assert duplicate["runtime_qualified"] is False and duplicate["full_linux_acceptance"] == "HOLD"
        assert duplicate["runtime_image"] == built["executable"]["image"]
        assert duplicate["linux_reference"] == identities["linux_reference"]
        assert (duplicate["guest_boots"], duplicate["actual_syscalls"], duplicate["completed_returns"],
                duplicate["real_terminal_syscalls"]) == (2, 82, 80, 2)
        assert (duplicate["fcntl_dupfd_calls"], duplicate["fcntl_dupfd_cloexec_calls"]) == (4, 6)
        assert duplicate["full_intermediate_buffer_bytes"] == 4096 * 80
        assert duplicate["exact_return_register_bytes"] == 160 * 80
        assert duplicate["terminal_sidecar_bytes"] == 2 * 160
        assert duplicate["new_pinned_reference_boots"] == 2
        assert duplicate["pinned_same_history_syscalls"] == duplicate["actual_Linux_host_history_syscalls"] == 82
        assert duplicate["same_history_pinned_Linux_equal"] is True
        assert duplicate["original_a_b_guests_executed_by_this_runner"] == 0
        assert duplicate["guest_memory_or_register_injection"] is False
        assert duplicate["expected_responses_in_guest_inputs"] is False
        assert duplicate["linked_guest_and_host_request_bytes_compared"] == 2 * 64 * 41
        assert duplicate["frozen_runtime_and_additional_test_source_roots_separately_bound"] is True
        cases = duplicate["results"]
        assert len(cases) == 2
        assert {(row["case"]["board"], row["case"]["variant"]) for row in cases} == {
            ("pc", "dupfd"), ("q35", "dupfd")}
        assert all(row["status"] == "PASS" and row["disk_unchanged"] is True for row in cases)
        assert all(row["pinned_linux"]["status"] == "PASS" for row in cases)
        assert dupfd.verify_inputs(duplicate) == built
        duplicate_artifacts = exact.verify_original_artifacts(duplicate)
        frozen = check_frozen_runtime_logs(identities["runtime"], built)
        for key,path in paths.items():
            assert identity(path) == identities[key]
        assert {name:identity(ROOT / name) for name in SOURCE_PATHS} == sources
        report.update(status="PASS", candidate_default105_qualified=True,
            source_commit=source_commit, reports=identities, source_inputs=sources,
            original102_matrix=target_binding, runtime_identity_checks=frozen,
            original_guest_artifacts=original_artifacts, dupfd_artifacts=duplicate_artifacts,
            binding_artifacts_readback=binding_readback, transport_artifacts_readback=transport_readback,
            pinned_history_readback=pinned_readback, selected604_readback=linux_readback,
            current_native_objects=105, native_call_sites=43, native_export_targets=33,
            binding_rejection_controls=223, preserved_TLS_GET_controls=179,
            additional_NONBLOCK_controls=44, explicit_callee_double_transport_calls=140,
            added_heptakernel_guest_boots=6, added_heptakernel_syscalls=240,
            added_completed_guest_returns=234, added_real_exit_calls=6,
            added_full_intermediate_buffer_bytes=4096 * 234,
            exact_same_history_pinned_linux_boots=6, same_history_pinned_syscalls=240,
            separate_pinned_reference_cases=604, separate_pinned_reference_boots=2,
            original102_guest_counts_not_added_to_the_six_additional_boots=True,
            original104_prefix_retained=True, started_monotonic_ns=started,
            finished_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        report.update(status="FAIL", candidate_default105_qualified=False, error=repr(error))
        raise
    finally:
        save()
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
