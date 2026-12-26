#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute original vector and ioctl campaigns against explicit fault-controls runtime102."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import tempfile
import time
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit("Vector/ioctl guest qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_vector_support as vector
import disk_init_fault_controls_matrix_support as roles

SCHEMA = "heptakernel.disk-init-fault-controls-vector40.v1"
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require
TOOLS = {"as", "ld", "objdump", "mke2fs", "debugfs", "e2fsck", "python", "qemu", "qemu_binary"}


def sources(candidate, matrix, built, observers):
    return vector.source_inputs(candidate, matrix, built, Path(__file__).resolve(), observers)


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    require(report["schema"] == SCHEMA and report["status"] == "PASS", "Expected passing runtime102 vector40 report")
    candidate, matrix, built, observers, reference, selection = vector.select(
        report["runtime_report"]["path"], report["linux_reference_report"]["path"])
    require(selection == report["selection"] and report["runtime_report"] == selection["runtime_report"] and
            report["linux_reference_report"] == selection["linux_reference"]["report"],
            "Candidate, baseline or original vector observer role changed")
    selected = vector.scope(report, built)
    inputs = sources(candidate, matrix, built, observers)
    require(inputs == report["source_inputs"] and set(report["input_snapshots"]) == set(inputs),
            "Vector/ioctl source inventory changed")
    for name, row in inputs.items():
        require(read_receipt(row) == read_receipt(report["input_snapshots"][name]), "Vector/ioctl source snapshot changed")
    require(type(report["tools"]) is dict and set(report["tools"]) == TOOLS, "Vector/ioctl tool inventory changed")
    for row in report["tools"].values():
        read_receipt(row)
    require(report["tools"]["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256, "Vector/ioctl QEMU release differs")
    output = Path(report["output"])
    require(output.is_absolute() and report["artifact_files"] == matrix.artifacts(output), "Vector/ioctl complete artifact inventory changed")
    replays = []
    with tempfile.TemporaryDirectory(prefix="runtime102-vector40-readback-") as temporary:
        for row in report["results"]:
            case, result = row["case"], row["result"]
            directory = output / case["name"]
            require(result["case"] == case and result["runtime_image"] == built["executable"]["image"] and
                    result["fixture"]["program"] == result["program"] and
                    roles.strict_json(read_receipt(row["original_case_report"])) == result and
                    row["original_case_report"]["path"] == str(directory / "report.json"), "Original vector case report changed")
            require(roles.strict_json((directory / "observations.json").read_bytes()) == result["observations"] and
                    result["program_created_after_runtime_and_observer_freeze"] is True and
                    result["program"]["created_monotonic_ns"] > report["all_inputs_frozen_monotonic_ns"] >
                    built["image_frozen_monotonic_ns"] and
                    result["program"]["frozen_monotonic_ns"] == report["all_inputs_frozen_monotonic_ns"],
                    "Vector/ioctl observation or stimulus freeze differs")
            disk = Path(result["fixture"]["image"]).read_bytes()
            require(result["disk_unchanged"] is True and type(result["backing_disk_bytes_compared"]) is int and
                    len(disk) == result["backing_disk_bytes_compared"] and
                    candidate.sha(disk) == result["fixture"]["image_sha256"] ==
                    result["disk_before_sha256"] == result["disk_after_sha256"], "Complete vector backing disk changed")
            binding = vector.machine_binding(directory, case, result, built, report["tools"]["qemu"]["path"], observers, matrix)
            require(binding == row["machine_binding"], "Saved vector machine binding differs")
            replays.append(vector.readback(directory, Path(temporary) / case["name"], case, result, built, observers, reference, matrix))
    require(report["artifact_files"] == matrix.artifacts(output), "Vector/ioctl replay changed original artifacts")
    for row in inputs.values():
        read_receipt(row)
    for row in (selection["runtime_report"], selection["owned20_selection"]["baseline34_selection"]["baseline_report"]):
        read_receipt(row)
    require(vector.read_reference(report["linux_reference_report"]["path"], observers["cloexec"])[1] ==
            selection["linux_reference"], "Original Linux reference artifacts changed during replay")
    return dict(status="PASS", saved_cases=len(selected), complete_original_vector_observations_rechecked=True,
        complete_physical_prediction_records_rechecked=True, candidate_baseline_source_roles_rechecked=True,
        saved_anonymous_physical_frames=sum(row["complete_anonymous_frames"] for row in replays),
        original_host_pc_q35_reference_rechecked=True, new_linux_executions=0,
        new_guest_executions=0, new_native_host_calls=0, new_compiler_executions=0)


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime-report", "linux-reference-report", "qemu", "qemu-binary", "output", "verify-report"):
        result.add_argument("--" + name, type=Path)
    group = result.add_mutually_exclusive_group()
    group.add_argument("--case", action="append", dest="selected_cases")
    group.add_argument("--group", action="append", choices=vector.GROUPS)
    group.add_argument("--smoke", action="store_true")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.linux_reference_report, args.qemu, args.qemu_binary, args.output,
                         args.selected_cases, args.group, args.smoke)), "Vector/ioctl replay arguments conflict")
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(all((args.runtime_report, args.linux_reference_report, args.qemu, args.qemu_binary, args.output)), "Missing vector guest argument")
    candidate, matrix, built, observers, reference, selection = vector.select(args.runtime_report, args.linux_reference_report)
    selected, cases = vector.selected_cases(names=args.selected_cases, groups=args.group, smoke=args.smoke)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), runtime_report=selection["runtime_report"],
        runtime_image=built["executable"]["image"], selection=selection, selected_cases=selected, results=[],
        linux_reference_report=selection["linux_reference"]["report"],
        runtime_qualified=False, default_profile_changed=False, full_linux_acceptance="HOLD",
        full_vector40_matrix_qualified=False, full_runtime_consumer_matrix_qualified=False,
        candidate_native_objects=102, privileged_host_calls=0, prior_guest_credit_transferred=False,
        historical_reports_rewritten=False, validator_functions_replaced=False,
        original_observer_bodies_reused=True, original_consumer_main_executed=False,
        general_usercopy_or_linux_compatibility_qualified=False, supervisor_fault_recovery_qualified=False,
        general_ioctl_or_execve_qualified=False,
        initial_six_frame_release_qualified=False, scheduler_or_smp_qualified=False)
    def save():
        candidate.write_json(output / "report.json", report)
    try:
        inputs = sources(candidate, matrix, built, observers)
        tools = {name: identity(matrix.legacy.executable(name)) for name in ("as", "ld", "objdump")}
        tools.update({name: identity(matrix.fixture_tools.executable(name)) for name in ("mke2fs", "debugfs", "e2fsck")})
        tools.update(python=identity(sys.executable), qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        require(set(tools) == TOOLS and tools["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256,
                "Vector/ioctl QEMU release or tool inventory differs")
        commands = []
        version = candidate.command(output, "qemu-version", [tools["qemu"]["path"], "--version"], commands).decode()
        require("10.0.13" in version, "Vector/ioctl QEMU version differs")
        snapshots = candidate.save_inputs(output, inputs)
        frozen = time.monotonic_ns()
        require(frozen > built["image_frozen_monotonic_ns"], "Vector/ioctl freeze predates selected runtime")
        report.update(source_inputs=inputs, input_snapshots=snapshots, tools=tools,
                      commands=commands, all_inputs_frozen_monotonic_ns=frozen)
        save()
        for case in cases:
            directory = output / case["name"]
            original = observers[case["group"]]
            result = matrix.json_value(original.run_case(directory, case,
                types.SimpleNamespace(qemu=tools["qemu"]["path"], reference=reference), built, frozen))
            report["results"].append(dict(case=case, result=result,
                original_case_report=identity(directory / "report.json"), machine_binding=vector.machine_binding(
                    directory, case, result, built, tools["qemu"]["path"], observers, matrix)))
            save()
            print(case["name"] + " PASS", flush=True)
        require(sources(candidate, matrix, built, observers) == inputs, "Vector/ioctl sources changed")
        report.update(status="PASS", full_vector40_matrix_qualified=cases == vector.cases(),
            artifact_files=matrix.artifacts(output), group_results=vector.group_contracts(report["results"]),
            **vector.totals(report["results"]))
        report["saved_replay"] = verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), full_vector40_matrix_qualified=False)
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ("status", "boots", "actual_syscalls",
        "completed_returns", "native_copied_bytes", "errno_returns", "full_vector40_matrix_qualified")}, sort_keys=True))


if __name__ == "__main__":
    main()
