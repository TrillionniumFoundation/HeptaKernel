#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run unchanged PMM10 bodies and full saved replay on fault-controls runtime102."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import tempfile
import time
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit("PMM guest qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_pmm_support as pmm
import disk_init_fault_controls_matrix_support as roles

SCHEMA = "heptakernel.disk-init-fault-controls-pmm10.v1"
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require
TOOLS = {"as", "ld", "objdump", "mke2fs", "debugfs", "e2fsck", "python", "qemu", "qemu_binary"}


def sources(candidate, matrix, built, observer):
    return pmm.source_inputs(candidate, matrix, built, Path(__file__).resolve(), observer)


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    require(report["schema"] == SCHEMA and report["status"] == "PASS", "Expected passing runtime102 PMM10 report")
    candidate, matrix, built, observer, selection = pmm.select(report["runtime_report"]["path"])
    require(selection == report["selection"] and report["runtime_report"] == selection["runtime_report"],
            "Candidate, baseline or PMM observer source role changed")
    selected = pmm.scope(report, built)
    inputs = sources(candidate, matrix, built, observer)
    require(inputs == report["source_inputs"] and set(report["input_snapshots"]) == set(inputs),
            "PMM source inventory changed")
    for name, row in inputs.items():
        require(read_receipt(row) == read_receipt(report["input_snapshots"][name]), "PMM source snapshot changed")
    require(type(report["tools"]) is dict and set(report["tools"]) == TOOLS, "PMM tool inventory changed")
    for row in report["tools"].values():
        read_receipt(row)
    require(report["tools"]["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256, "PMM QEMU release differs")
    output = Path(report["output"])
    require(output.is_absolute() and report["artifact_files"] == matrix.artifacts(output), "PMM complete artifact inventory changed")
    replays = []
    with tempfile.TemporaryDirectory(prefix="runtime102-pmm10-readback-") as temporary:
        for row in report["results"]:
            case, result = row["case"], row["result"]
            directory = output / case["name"]
            require(result["status"] == "PASS" and
                    roles.strict_json(read_receipt(row["original_case_report"])) == result and
                    row["original_case_report"]["path"] == str(directory / "report.json"), "Original PMM case report changed")
            require(result["case"] == case and result["runtime_image"] == built["executable"]["image"] and
                    result["fixture"]["program"] == result["program"], "PMM case/image/program binding differs")
            require(result["program"]["created_monotonic_ns"] > report["all_inputs_frozen_monotonic_ns"] >
                    built["image_frozen_monotonic_ns"] and
                    result["program"]["frozen_monotonic_ns"] == report["all_inputs_frozen_monotonic_ns"],
                    "PMM program predates frozen runtime or observers")
            require(identity(result["fixture"]["image"]) == row["disk_after"] and
                    row["disk_after"]["sha256"] == result["fixture"]["image_sha256"] and result["disk_unchanged"] is True,
                    "Complete PMM backing disk changed")
            machine = pmm.machine_binding(directory, case, result, built, report["tools"]["qemu"]["path"], matrix)
            require(machine == row["machine_binding"], "Saved PMM machine binding differs")
            replays.append(pmm.readback(directory, Path(temporary) / case["name"], case, result, built, observer, matrix))
    require(report["artifact_files"] == matrix.artifacts(output), "PMM readback changed original artifacts")
    for row in inputs.values():
        read_receipt(row)
    for row in (selection["runtime_report"], selection["baseline34_selection"]["baseline_report"]):
        read_receipt(row)
    return dict(status="PASS", saved_cases=len(selected), saved_snapshots=sum(row["saved_snapshots"] for row in replays),
        original_corruption_controls=sum(row["observer_controls"] for row in replays),
        original_hardware_irqs=sum(row["hardware_irqs"] for row in replays),
        complete_original_pmm_observations_rechecked=True, candidate_baseline_source_roles_rechecked=True,
        new_guest_executions=0, new_native_host_calls=0, new_compiler_executions=0)


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime-report", "qemu", "qemu-binary", "output", "verify-report"):
        result.add_argument("--" + name, type=Path)
    group = result.add_mutually_exclusive_group()
    group.add_argument("--case", action="append", dest="selected_cases")
    group.add_argument("--smoke", action="store_true")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.qemu, args.qemu_binary, args.output,
                         args.selected_cases, args.smoke)), "PMM readback arguments conflict")
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(all((args.runtime_report, args.qemu, args.qemu_binary, args.output)), "Missing PMM guest argument")
    candidate, matrix, built, observer, selection = pmm.select(args.runtime_report)
    selected = ["pmm-pc-16m"] if args.smoke else args.selected_cases
    cases = pmm.cases(selected)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), runtime_report=selection["runtime_report"],
        runtime_image=built["executable"]["image"], selection=selection, selected_cases=selected, results=[],
        runtime_qualified=False, default_profile_changed=False, full_linux_acceptance="HOLD",
        full_pmm10_matrix_qualified=False, full_runtime_consumer_matrix_qualified=False,
        candidate_native_objects=102, privileged_host_calls=0, prior_guest_credit_transferred=False,
        historical_reports_rewritten=False, validator_functions_replaced=False,
        original_pmm_body_unchanged=True, original_consumer_main_executed=False,
        physical_reclamation_qualified=False, general_memory_management_qualified=False,
        smp_or_concurrent_allocation_qualified=False, scheduler_qualified=False)
    def save():
        candidate.write_json(output / "report.json", report)
    try:
        inputs = sources(candidate, matrix, built, observer)
        tools = {name: identity(matrix.legacy.executable(name)) for name in ("as", "ld", "objdump")}
        tools.update({name: identity(matrix.fixture_tools.executable(name)) for name in ("mke2fs", "debugfs", "e2fsck")})
        tools.update(python=identity(sys.executable), qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        require(set(tools) == TOOLS and tools["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256,
                "PMM QEMU release or tool inventory differs")
        commands = []
        version = candidate.command(output, "qemu-version", [tools["qemu"]["path"], "--version"], commands).decode()
        require("10.0.13" in version, "PMM QEMU version differs")
        snapshots = candidate.save_inputs(output, inputs)
        frozen = time.monotonic_ns()
        require(frozen > built["image_frozen_monotonic_ns"], "PMM freeze predates selected runtime")
        report.update(source_inputs=inputs, input_snapshots=snapshots, tools=tools,
                      commands=commands, all_inputs_frozen_monotonic_ns=frozen)
        save()
        for case in cases:
            directory = output / case["name"]
            result = observer.run_case(directory, case, types.SimpleNamespace(qemu=tools["qemu"]["path"]), built, frozen)
            result = matrix.json_value(result)
            report["results"].append(dict(case=case, result=result, original_case_report=identity(directory / "report.json"),
                disk_after=identity(result["fixture"]["image"]), machine_binding=pmm.machine_binding(directory,
                    case, result, built, tools["qemu"]["path"], matrix)))
            save()
            print(case["name"] + " PASS", flush=True)
        require(sources(candidate, matrix, built, observer) == inputs, "PMM sources changed during execution")
        report.update(status="PASS", full_pmm10_matrix_qualified=cases == pmm.cases(),
                      artifact_files=matrix.artifacts(output), **pmm.totals(report["results"]))
        report["saved_replay"] = verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), full_pmm10_matrix_qualified=False)
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ("status", "boots", "saved_snapshots", "actual_syscalls",
        "completed_returns", "observer_controls", "full_pmm10_matrix_qualified")}, sort_keys=True))


if __name__ == "__main__":
    main()
