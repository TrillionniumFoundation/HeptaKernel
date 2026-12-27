#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run all unchanged baseline34 consumer bodies on the real callback103 image.

The selector retains separate actual callback103, parent102 and original101
reports. No image count, historical report or original verifier is rewritten.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
import time
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit("Guest qualification requires Python assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_callback_complete_v1_matrix_support as roles

SCHEMA = "heptakernel.callback-complete-v1-baseline34.v1"
identity, require, read_receipt = roles.identity, roles.require, roles.read_receipt
TOOLS = {"as", "ld", "objdump", "mke2fs", "debugfs", "e2fsck", "python", "qemu", "qemu_binary"}


def sources(candidate, matrix, built):
    return roles.source_inputs(candidate, matrix, built, Path(__file__).resolve())


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    require(report["schema"] == SCHEMA and report["status"] == "PASS",
            "Expected a passing callback103 baseline34 report")
    candidate, matrix, built, binding = roles.select(report["runtime_report"]["path"])
    require(binding == report["selection"] and binding["runtime_report"] == report["runtime_report"],
            "Candidate, baseline or consumer role binding changed")
    expected = roles.scope(report, built, matrix)
    require(report["source_inputs"] == sources(candidate, matrix, built) and
            set(report["input_snapshots"]) == set(report["source_inputs"]),
            "Guest source inventory changed")
    for name, row in report["source_inputs"].items():
        require(read_receipt(row) == read_receipt(report["input_snapshots"][name]),
                "Guest source snapshot changed")
    require(type(report["tools"]) is dict and set(report["tools"]) == TOOLS,
            "Complete guest tool inventory differs")
    for row in report["tools"].values():
        read_receipt(row)
    require(report["tools"]["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256,
            "QEMU release changed")
    require(roles.qemu_pair(report["tools"]) == report["qemu_pair"],
            "Saved QEMU launcher/runtime pair differs")
    roles.commands(report)
    output = Path(report["output"])
    require(output.is_absolute() and report["artifact_files"] == matrix.artifacts(output),
            "Complete guest artifact inventory changed")
    replayed_timers = []
    with tempfile.TemporaryDirectory(prefix="callback103-baseline34-readback-") as temporary:
        for row in report["results"]:
            case, result = row["case"], row["result"]
            directory = output / case["name"]
            require(result["fixture"]["program"] == result["program"],
                    "Case and disk use different programs")
            require(result["status"] == "PASS" and
                    roles.strict_json(read_receipt(row["original_case_report"])) == result and
                    row["original_case_report"]["path"] == str(directory / "report.json"),
                    "Original consumer report changed")
            if "runtime_image" in result:
                require(result["runtime_image"] == built["executable"]["image"],
                        "Consumer used another candidate image")
            require(result["program"]["created_monotonic_ns"] > report["all_inputs_frozen_monotonic_ns"] >
                    built["image_frozen_monotonic_ns"], "Program predates frozen runtime or consumers")
            require(candidate.sha(Path(result["fixture"]["image"]).read_bytes()) ==
                    result["fixture"]["image_sha256"] and result["disk_unchanged"] is True,
                    "Backing disk changed")
            module = result.get("module")
            observed_binding = matrix.machine_binding(directory, case, result["machine"], built,
                result["fixture"], report["tools"]["qemu"]["path"], module)
            require(row["machine_binding"] == observed_binding, "Saved machine binding differs")
            replay = Path(temporary) / case["name"]
            replay.mkdir()
            if case["group"] == "timer":
                replayed_timers.append(matrix.timer_readback(directory, replay, built, result))
            else:
                (replay / "debug.log").write_bytes((directory / "debug.log").read_bytes())
                if case["group"] == "process":
                    observed = matrix.process_observer.observe(replay, built, result["fixture"], result["machine"])
                    expected_file = "expected-process.json"
                else:
                    observed = matrix.support.observe(replay, built, result["fixture"], result["machine"],
                        case["kind"], Path(module["path"]) if module else None)
                    expected_file = "expected-calls.json"
                    require(candidate.sha(Path(result["fixture"]["image"]).read_bytes()) ==
                            result["disk_before_sha256"] == result["disk_after_sha256"],
                            "Consumer disk before/after binding differs")
                require(matrix.json_value(observed) == result["observations"],
                        "Complete original observations differ")
                require((replay / expected_file).read_bytes() == (directory / expected_file).read_bytes(),
                        "Original expected workload records differ")
    require(report["artifact_files"] == matrix.artifacts(output), "Readback changed original artifacts")
    require(identity(binding["runtime_report"]["path"]) == binding["runtime_report"] and
            identity(binding["baseline_report"]["path"]) == binding["baseline_report"],
            "Runtime reports changed during consumer readback")
    for row in binding["source_roles"].values():
        read_receipt(row)
    return dict(status="PASS", saved_cases=len(expected), case_groups=report["case_groups"],
        new_guest_executions=0, new_native_host_calls=0, new_compiler_executions=0,
        full_saved_observations_rechecked=True, candidate_and_baseline_roles_rechecked=True,
        timer_hardware_irqs=sum(row["hardware_irqs"] for row in replayed_timers),
        timer_observer_controls=sum(row["observer_controls"] for row in replayed_timers))


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime-report", "qemu", "qemu-binary", "output", "verify-report"):
        result.add_argument("--" + name, type=Path)
    group = result.add_mutually_exclusive_group()
    group.add_argument("--case", action="append", dest="selected_cases")
    group.add_argument("--group", action="append", choices=roles.GROUPS)
    group.add_argument("--smoke", action="store_true")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.qemu, args.qemu_binary, args.output,
                         args.selected_cases, args.smoke, args.group)), "Readback arguments conflict")
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(all((args.runtime_report, args.qemu, args.qemu_binary, args.output)), "Missing guest argument")
    candidate, matrix, built, binding = roles.select(args.runtime_report)
    selected, rows = roles.selected_cases(matrix, names=args.selected_cases, groups=args.group, smoke=args.smoke)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
        runtime_report=binding["runtime_report"], runtime_image=built["executable"]["image"],
        selection=binding, selected_cases=selected, results=[],
        default_profile_changed=False, runtime_qualified=False, full_linux_acceptance="HOLD",
        full_baseline34_matrix_qualified=False, full_runtime_consumer_matrix_qualified=False,
        privileged_host_calls=0, candidate_native_objects=103,
        prior_guest_credit_transferred=False, validator_functions_replaced=False,
        historical_reports_rewritten=False, original_guest_observers_unchanged=True,
        ordinary_process_timer_bodies_reused=True, internal_import_calls_directly_traced=False)
    try:
        inputs = sources(candidate, matrix, built)
        tools = {name: identity(matrix.legacy.executable(name)) for name in ("as", "ld", "objdump")}
        tools.update({name: identity(matrix.fixture_tools.executable(name))
                      for name in ("mke2fs", "debugfs", "e2fsck")})
        tools.update(python=identity(sys.executable), qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        require(set(tools) == TOOLS and tools["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256,
                "Qualified QEMU release or guest tool inventory differs")
        pair = roles.qemu_pair(tools)
        commands = []
        version = candidate.command(output, "qemu-version", [tools["qemu"]["path"], "--version"], commands).decode()
        require("10.0.13" in version, "QEMU version differs")
        snapshots = candidate.common.save_inputs(output, inputs)
        frozen = time.monotonic_ns()
        require(frozen > built["image_frozen_monotonic_ns"], "Guest freeze predates candidate")
        report.update(source_inputs=inputs, input_snapshots=snapshots, tools=tools, qemu_pair=pair,
                      commands=commands, all_inputs_frozen_monotonic_ns=frozen)
        candidate.write_json(output / "report.json", report)
        for case in rows:
            directory = output / case["name"]
            run_args = types.SimpleNamespace(qemu=tools["qemu"]["path"], readonly_media=case["readonly"])
            if case["group"] == "timer":
                result = matrix.timer_observer.run_case(directory, case["board"], case["variant"],
                    case["block_size"], run_args, built, frozen)
            elif case["group"] == "process":
                result = matrix.run_process(directory, case, run_args, built, frozen)
            else:
                result = matrix.legacy.run_case(directory, case, run_args, built, frozen)
            result = matrix.json_value(result)
            report["results"].append(dict(case=case, result=result,
                original_case_report=identity(directory / "report.json"),
                machine_binding=matrix.machine_binding(directory, case, result["machine"], built,
                    result["fixture"], tools["qemu"]["path"], result.get("module"))))
            candidate.write_json(output / "report.json", report)
            print(case["name"] + " PASS", flush=True)
        require(sources(candidate, matrix, built) == inputs, "Sources changed during guest qualification")
        counts = [matrix.execution_counts(row["case"], row["result"]) for row in report["results"]]
        report.update(status="PASS", boots=len(rows), actual_syscalls=sum(row[0] for row in counts),
            completed_returns=sum(row[1] for row in counts), full_baseline34_matrix_qualified=rows == matrix.cases(),
            case_groups={group: sum(case["group"] == group for case in rows) for group in roles.GROUPS},
            artifact_files=matrix.artifacts(output))
        report["saved_replay"] = verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), full_baseline34_matrix_qualified=False)
        raise
    finally:
        candidate.write_json(output / "report.json", report)
    print(json.dumps({key: report[key] for key in ("status", "boots", "actual_syscalls", "completed_returns",
        "case_groups", "full_baseline34_matrix_qualified", "full_runtime_consumer_matrix_qualified")}, sort_keys=True))


if __name__ == "__main__":
    main()
