#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run four unchanged VFS consumer campaigns against fault-controls runtime102."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
import time
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit("VFS guest qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_vfs_support as vfs
import disk_init_fault_controls_matrix_support as roles

SCHEMA = "heptakernel.disk-init-fault-controls-vfs14.v1"
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require
TOOLS = {"as", "ld", "objdump", "mke2fs", "debugfs", "e2fsck", "python", "qemu", "qemu_binary"}


def sources(candidate, matrix, built, observers):
    return vfs.source_inputs(candidate, matrix, built, observers, Path(__file__).resolve())


OBSERVER_OUTPUTS = {
    "large-directory": ("expected-calls.json", "observations.json"),
    "path-stat": ("expected-path-stat.json",),
    "newfstatat": ("expected-newfstatat.json",),
    "usercopy": ("expected-calls.json", "expected-memory.json", "observations.json"),
}


def replay_observation(directory, replay, case, result, built, observer, matrix):
    replay.mkdir()
    for name in ("debug.log", "hardware.log"):
        (replay / name).write_bytes((directory / name).read_bytes())
    group = case["group"]
    if group == "large-directory":
        observed = matrix.support.observe(replay, built, result["fixture"], result["machine"], "positive")
    elif group == "usercopy":
        module = result.get("module")
        observed = observer.observe(replay, built, result["fixture"], result["machine"],
                                    Path(module["path"]) if module else None)
    else:
        observed = observer.observe(replay, built, result["fixture"], result["machine"])
    for name in OBSERVER_OUTPUTS[group]:
        require((replay / name).read_bytes() == (directory / name).read_bytes(),
                "Original complete VFS observer output differs: " + name)
    return observed


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    require(report["schema"] == SCHEMA and report["status"] == "PASS", "Expected a passing runtime102 vfs14 report")
    candidate, matrix, built, observers, selection = vfs.select(report["runtime_report"]["path"])
    require(selection == report["selection"] and report["runtime_report"] == selection["runtime_report"],
            "Candidate, original baseline or VFS observer role changed")
    expected = vfs.scope(report, built)
    inputs = sources(candidate, matrix, built, observers)
    require(report["source_inputs"] == inputs and set(report["input_snapshots"]) == set(inputs),
            "VFS source inventory changed")
    for name, row in inputs.items():
        require(read_receipt(row) == read_receipt(report["input_snapshots"][name]), "VFS source snapshot changed")
    require(type(report["tools"]) is dict and set(report["tools"]) == TOOLS, "VFS tool inventory differs")
    for row in report["tools"].values():
        read_receipt(row)
    require(report["tools"]["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256, "VFS QEMU release differs")
    output = Path(report["output"])
    require(output.is_absolute() and report["artifact_files"] == matrix.artifacts(output),
            "Complete VFS artifact inventory changed")
    with tempfile.TemporaryDirectory(prefix="runtime102-vfs14-readback-") as temporary:
        for row in report["results"]:
            case, result = row["case"], row["result"]
            directory = output / case["name"]
            require(result["status"] == "PASS" and
                    roles.strict_json(read_receipt(row["original_case_report"])) == result and
                    row["original_case_report"]["path"] == str(directory / "report.json"),
                    "Original VFS case report changed")
            if case["group"] == "large-directory":
                require(result["board"] == case["board"] and result["guest_boots"] == 1 and
                        result["fixture_only"] is False, "Large-directory guest execution missing")
            else:
                require(result["case"] == case and result["runtime_image"] == built["executable"]["image"],
                        "VFS case runtime differs")
            require(result["fixture"]["program"] == result["program"], "VFS disk program differs")
            require(roles.strict_json((directory / "vfs-observations.json").read_bytes()) == result["observations"],
                    "Complete saved VFS observations differ")
            require(roles.strict_json((directory / "program/program.json").read_bytes()) == result["program"],
                    "Original saved VFS program differs")
            require(result["program"]["created_monotonic_ns"] > report["all_inputs_frozen_monotonic_ns"] >
                    built["image_frozen_monotonic_ns"] and
                    result["program"]["frozen_monotonic_ns"] == report["all_inputs_frozen_monotonic_ns"],
                    "VFS stimulus predates its frozen runtime and observers")
            disk = Path(result["fixture"]["image"]).read_bytes()
            require(result["disk_unchanged"] is True and len(disk) == result["backing_disk_bytes_compared"] and
                    candidate.sha(disk) == result["fixture"]["image_sha256"] ==
                    result["disk_before_sha256"] == result["disk_after_sha256"], "Complete VFS backing disk changed")
            binding = vfs.machine_binding(directory, case, result, built,
                report["tools"]["qemu"]["path"], observers, matrix)
            require(binding == row["machine_binding"], "Saved VFS machine binding differs")
            observed = replay_observation(directory, Path(temporary) / case["name"],
                case, result, built, observers[case["group"]], matrix)
            require(matrix.json_value(observed) == result["observations"], "Complete original VFS observation differs")
    require(report["artifact_files"] == matrix.artifacts(output), "VFS readback changed original artifacts")
    for row in inputs.values():
        read_receipt(row)
    original = selection["baseline_selection"]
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
    group.add_argument("--group", action="append", choices=vfs.GROUPS)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.qemu, args.qemu_binary, args.output,
                         args.selected_cases, args.group)), "VFS readback arguments conflict")
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(all((args.runtime_report, args.qemu, args.qemu_binary, args.output)), "Missing VFS guest argument")
    candidate, matrix, built, observers, selection = vfs.select(args.runtime_report)
    selected, cases = vfs.selected_cases(names=args.selected_cases, groups=args.group)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), runtime_report=selection["runtime_report"],
        runtime_image=built["executable"]["image"], selection=selection, selected_cases=selected, results=[],
        default_profile_changed=False, runtime_qualified=False, full_linux_acceptance="HOLD",
        full_vfs14_matrix_qualified=False, full_runtime_consumer_matrix_qualified=False,
        privileged_host_calls=0, candidate_native_objects=102, prior_guest_credit_transferred=False,
        validator_functions_replaced=False, historical_reports_rewritten=False,
        original_consumer_main_executed=False, original_observer_bodies_reused=True,
        root_paths=False, fixture_only=False, general_usercopy_qualified=False, scheduler_or_smp_qualified=False)
    def save():
        candidate.write_json(output / "report.json", report)
    try:
        inputs = sources(candidate, matrix, built, observers)
        tools = {name: identity(matrix.legacy.executable(name)) for name in ("as", "ld", "objdump")}
        tools.update({name: identity(matrix.fixture_tools.executable(name)) for name in ("mke2fs", "debugfs", "e2fsck")})
        tools.update(python=identity(sys.executable), qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        require(set(tools) == TOOLS and tools["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256,
                "VFS tool inventory or QEMU release differs")
        commands = []
        version = candidate.command(output, "qemu-version", [tools["qemu"]["path"], "--version"], commands).decode()
        require("10.0.13" in version, "VFS QEMU version differs")
        snapshots = candidate.save_inputs(output, inputs)
        frozen = time.monotonic_ns()
        require(frozen > built["image_frozen_monotonic_ns"], "VFS freeze predates candidate")
        report.update(source_inputs=inputs, input_snapshots=snapshots, tools=tools,
                      commands=commands, all_inputs_frozen_monotonic_ns=frozen)
        save()
        for case in cases:
            directory = output / case["name"]
            observer = observers[case["group"]]
            run_args = types.SimpleNamespace(qemu=tools["qemu"]["path"], root_paths=False, fixture_only=False)
            if case["group"] == "large-directory":
                result = observer.run_case(directory, case["board"], run_args, built, frozen)
            else:
                result = observer.run_case(directory, case, run_args, built, frozen)
            result = matrix.json_value(result)
            candidate.write_json(directory / "vfs-observations.json", result["observations"])
            report["results"].append(dict(case=case, result=result,
                original_case_report=identity(directory / "report.json"),
                machine_binding=vfs.machine_binding(directory, case, result, built,
                    tools["qemu"]["path"], observers, matrix)))
            save()
            print(case["name"] + " PASS", flush=True)
        require(sources(candidate, matrix, built, observers) == inputs, "VFS sources changed during guest execution")
        counts = [vfs.expected_counts(row["case"]) for row in report["results"]]
        report.update(status="PASS", boots=len(cases), full_vfs14_matrix_qualified=cases == vfs.cases(),
            case_groups={group: sum(case["group"] == group for case in cases) for group in vfs.GROUPS},
            artifact_files=matrix.artifacts(output), **{key: sum(row[key] for row in counts) for key in
                ("actual_syscalls", "completed_returns", "terminal_calls")})
        report["saved_replay"] = verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), full_vfs14_matrix_qualified=False,
                      artifact_files=matrix.artifacts(output))
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ("status", "boots", "actual_syscalls", "completed_returns",
        "terminal_calls", "full_vfs14_matrix_qualified")}, sort_keys=True))


if __name__ == "__main__":
    main()
