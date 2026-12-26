#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run four unchanged stop/memory campaigns against explicit fault-controls runtime102."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
import time
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory guest qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_memory_support as memory
import disk_init_fault_controls_matrix_support as roles

SCHEMA = "heptakernel.disk-init-fault-controls-memory16.v1"
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require
TOOLS = {"as", "ld", "objdump", "mke2fs", "debugfs", "e2fsck", "python", "qemu", "qemu_binary"}


def sources(candidate, matrix, built, observers):
    return memory.source_inputs(candidate, matrix, built, Path(__file__).resolve(), observers)


def replay_observation(directory, replay, case, result, built, observer):
    # The stop observer reads without creating files; retaining its original
    # directory also retains the exact raw hardware-log receipt it returns.
    if case["group"] == "stop":
        return observer.observe(directory, built, result["fixture"], result["machine"])
    replay.mkdir()
    for name in ("debug.log", "hardware.log"):
        (replay / name).write_bytes((directory / name).read_bytes())
    if case["group"] == "permission-fault":
        observed = observer.observe(replay, built, result["fixture"], result["machine"])
    else:
        module = result.get("module")
        observed = observer.observe(replay, built, result["fixture"], result["machine"],
                                    Path(module["path"]) if module else None)
    for name in ("expected-calls.json", "expected-vm.json", "observations.json"):
        require((replay / name).read_bytes() == (directory / name).read_bytes(),
                "Original complete memory observer output differs: " + name)
    return observed


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    require(report["schema"] == SCHEMA and report["status"] == "PASS", "Expected a passing runtime102 memory16 report")
    candidate, matrix, built, observers, selection = memory.select(report["runtime_report"]["path"])
    require(selection == report["selection"] and report["runtime_report"] == selection["runtime_report"],
            "Candidate, original baseline or memory observer role changed")
    expected = memory.scope(report, built)
    inputs = sources(candidate, matrix, built, observers)
    require(report["source_inputs"] == inputs and set(report["input_snapshots"]) == set(inputs),
            "Memory source inventory changed")
    for name, row in inputs.items():
        require(read_receipt(row) == read_receipt(report["input_snapshots"][name]), "Memory source snapshot changed")
    require(type(report["tools"]) is dict and set(report["tools"]) == TOOLS, "Memory tool inventory differs")
    for row in report["tools"].values():
        read_receipt(row)
    require(report["tools"]["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256, "Memory QEMU release differs")
    output = Path(report["output"])
    require(output.is_absolute() and report["artifact_files"] == matrix.artifacts(output),
            "Complete memory artifact inventory changed")
    with tempfile.TemporaryDirectory(prefix="runtime102-memory16-readback-") as temporary:
        for row in report["results"]:
            case, result = row["case"], row["result"]
            directory = output / case["name"]
            require(result["status"] == "PASS" and
                    roles.strict_json(read_receipt(row["original_case_report"])) == result and
                    row["original_case_report"]["path"] == str(directory / "report.json"),
                    "Original memory case report changed")
            require(result["runtime_image"] == built["executable"]["image"] and
                    result["fixture"]["program"] == result["program"], "Memory case image or disk program differs")
            require(roles.strict_json((directory / "observations.json").read_bytes()) == result["observations"],
                    "Original saved memory observations differ")
            require(roles.strict_json((directory / "program/program.json").read_bytes()) == result["program"],
                    "Original saved memory program differs")
            require(result["program"]["created_monotonic_ns"] > report["all_inputs_frozen_monotonic_ns"] >
                    built["image_frozen_monotonic_ns"] and
                    result["program"]["frozen_monotonic_ns"] == report["all_inputs_frozen_monotonic_ns"],
                    "Memory stimulus predates its frozen runtime and observers")
            disk = Path(result["fixture"]["image"]).read_bytes()
            require(result["disk_unchanged"] is True and len(disk) == result["backing_disk_bytes_compared"] and
                    candidate.sha(disk) == result["fixture"]["image_sha256"] ==
                    result["disk_before_sha256"] == result["disk_after_sha256"], "Complete memory backing disk changed")
            binding = memory.machine_binding(directory, case, result, built,
                report["tools"]["qemu"]["path"], observers, matrix)
            require(binding == row["machine_binding"], "Saved memory machine binding differs")
            observed = replay_observation(directory, Path(temporary) / case["name"],
                case, result, built, observers[case["group"]])
            require(matrix.json_value(observed) == result["observations"], "Complete original memory observation differs")
    require(report["artifact_files"] == matrix.artifacts(output), "Memory readback changed original artifacts")
    for row in inputs.values():
        read_receipt(row)
    original = selection["baseline34_selection"]
    for row in (selection["runtime_report"], original["baseline_report"]):
        read_receipt(row)
    return dict(status="PASS", saved_cases=len(expected), full_original_observations_rechecked=True,
        distinct_candidate_baseline_and_observer_roles_rechecked=True, case_groups=report["case_groups"],
        new_guest_executions=0, new_native_host_calls=0, new_compiler_executions=0)


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime-report", "qemu", "qemu-binary", "output", "verify-report"):
        result.add_argument("--" + name, type=Path)
    group = result.add_mutually_exclusive_group()
    group.add_argument("--case", action="append", dest="selected_cases")
    group.add_argument("--group", action="append", choices=memory.GROUPS)
    group.add_argument("--smoke", action="store_true")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.qemu, args.qemu_binary, args.output,
                         args.selected_cases, args.group, args.smoke)), "Memory readback arguments conflict")
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(all((args.runtime_report, args.qemu, args.qemu_binary, args.output)), "Missing memory guest argument")
    candidate, matrix, built, observers, selection = memory.select(args.runtime_report)
    selected, cases = memory.selected_cases(names=args.selected_cases, groups=args.group, smoke=args.smoke)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), runtime_report=selection["runtime_report"],
        runtime_image=built["executable"]["image"], selection=selection, selected_cases=selected, results=[],
        default_profile_changed=False, runtime_qualified=False, full_linux_acceptance="HOLD",
        full_memory16_matrix_qualified=False, full_runtime_consumer_matrix_qualified=False,
        privileged_host_calls=0, candidate_native_objects=102, prior_guest_credit_transferred=False,
        validator_functions_replaced=False, historical_reports_rewritten=False,
        original_consumer_main_executed=False, original_observer_bodies_reused=True,
        general_fault_recovery_qualified=False, initial_six_frame_release_qualified=False,
        scheduler_or_smp_qualified=False, internal_native_calls_directly_traced=False)
    def save():
        candidate.write_json(output / "report.json", report)
    try:
        inputs = sources(candidate, matrix, built, observers)
        tools = {name: identity(matrix.legacy.executable(name)) for name in ("as", "ld", "objdump")}
        tools.update({name: identity(matrix.fixture_tools.executable(name)) for name in ("mke2fs", "debugfs", "e2fsck")})
        tools.update(python=identity(sys.executable), qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        require(set(tools) == TOOLS and tools["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256,
                "Memory tool inventory or QEMU release differs")
        commands = []
        version = candidate.command(output, "qemu-version", [tools["qemu"]["path"], "--version"], commands).decode()
        require("10.0.13" in version, "Memory QEMU version differs")
        snapshots = candidate.save_inputs(output, inputs)
        frozen = time.monotonic_ns()
        require(frozen > built["image_frozen_monotonic_ns"], "Memory freeze predates candidate")
        report.update(source_inputs=inputs, input_snapshots=snapshots, tools=tools,
                      commands=commands, all_inputs_frozen_monotonic_ns=frozen)
        save()
        for case in cases:
            directory = output / case["name"]
            observer = observers[case["group"]]
            run_args = types.SimpleNamespace(qemu=tools["qemu"]["path"])
            if case["group"] == "stop":
                result = memory.run_stop(directory, case, run_args, built, frozen, observer, matrix)
            elif case["group"] == "permission-fault":
                result = observer.run_case(directory, case["board"], case["fault"], case["ordinal"],
                                           run_args, built, frozen)
            else:
                result = observer.run_case(directory, case, run_args, built, frozen)
            result = matrix.json_value(result)
            report["results"].append(dict(case=case, result=result,
                original_case_report=identity(directory / "report.json"),
                machine_binding=memory.machine_binding(directory, case, result, built,
                    tools["qemu"]["path"], observers, matrix)))
            save()
            print(case["name"] + " PASS", flush=True)
        require(sources(candidate, matrix, built, observers) == inputs, "Memory sources changed during guest execution")
        counts = [memory.execution_counts(row["case"], row["result"]) for row in report["results"]]
        report.update(status="PASS", boots=len(cases), full_memory16_matrix_qualified=cases == memory.cases(),
            case_groups={group: sum(case["group"] == group for case in cases) for group in memory.GROUPS},
            artifact_files=matrix.artifacts(output), **{key: sum(row[key] for row in counts) for key in
                ("actual_syscalls", "completed_returns", "delivered_exceptions", "native_stop_report_calls")})
        report["saved_replay"] = verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), full_memory16_matrix_qualified=False)
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ("status", "boots", "actual_syscalls", "completed_returns",
        "delivered_exceptions", "native_stop_report_calls", "full_memory16_matrix_qualified")}, sort_keys=True))


if __name__ == "__main__":
    main()
