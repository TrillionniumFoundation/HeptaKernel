#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Four original loader-alias refusal observations on explicit runtime102 callers."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import tempfile
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit("Loader-alias guest qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_fault_controls_alias_support as alias
import disk_init_fault_controls_matrix_support as roles
SCHEMA = "heptakernel.disk-init-fault-controls-alias-4.v1"
identity, read_receipt, require = roles.identity, roles.read_receipt, roles.require
TOOLS = {"as", "cc", "ld", "objcopy", "objdump", "mke2fs", "debugfs", "e2fsck", "python", "qemu", "qemu_binary"}


def sources(candidate, matrix, built, observer):
    return alias.source_inputs(candidate, matrix, built, observer, Path(__file__).resolve())


def verify_case(row, directory, replay, variant, frozen, candidate, matrix, observer, qemu):
    case, result = row["case"], row["result"]
    require(roles.strict_json(read_receipt(row["case_report"])) == result and
            row["case_report"]["path"] == str(directory / "report.json") and result["case"] == case and
            result["runtime_image"] == variant["executable"]["image"], "Loader-alias case report or image changed")
    fixture, program = result["fixture"], result["program"]
    require(fixture["program"] == program and program["created_monotonic_ns"] > frozen and
            program["frozen_monotonic_ns"] == fixture["frozen_monotonic_ns"] == frozen and
            program["created_monotonic_ns"] < fixture["created_monotonic_ns"] < result["machine"]["started_monotonic_ns"] and
            roles.strict_json((directory / "program/program.json").read_bytes()) == program and
            roles.strict_json((directory / "disk/runtime-fixture.json").read_bytes()) == fixture,
            "Loader-alias stimulus or image/disk/launch chronology differs")
    disk = Path(fixture["image"]).read_bytes()
    require(result["disk_unchanged"] is True and len(disk) == result["backing_disk_bytes_compared"] and
            candidate.sha(disk) == fixture["image_sha256"] == result["disk_before_sha256"] == result["disk_after_sha256"],
            "Loader-alias complete backing disk changed")
    binding = matrix.machine_binding(directory, case, result["machine"], variant, fixture, qemu, None)
    require(binding == row["machine_binding"], "Loader-alias original machine binding differs")
    replay.mkdir()
    for name in ("debug.log", "hardware.log"):
        (replay / name).write_bytes((directory / name).read_bytes())
    observed = observer.observe(replay, variant, fixture, result["machine"], alias.CATALOG[case["refusal"]])
    require(matrix.json_value(observed) == result["observations"] ==
            roles.strict_json((directory / "observations.json").read_bytes()), "Complete original loader-alias observations differ")


def verify(report):
    if isinstance(report, (str, Path)):
        report = roles.strict_json(Path(report).read_bytes())
    require(report["schema"] == SCHEMA and report["status"] == "PASS", "Expected passing runtime102 loader-alias report")
    candidate, matrix, built, observer, selection = alias.select(report["runtime_report"]["path"])
    require(report["selection"] == selection and report["runtime_report"] == selection["runtime_report"],
            "Loader-alias candidate/baseline/observer role changed")
    alias.scope(report, built)
    inputs = sources(candidate, matrix, built, observer)
    require(report["source_inputs"] == inputs and set(report["input_snapshots"]) == set(inputs), "Loader-alias source inventory changed")
    for name, row in inputs.items():
        require(read_receipt(row) == read_receipt(report["input_snapshots"][name]), "Loader-alias frozen source changed")
    require(set(report["tools"]) == TOOLS and
            all(report["tools"][name] == built["tools"][name] for name in ("cc", "ld", "objcopy")),
            "Loader-alias tool inventory or retained build tool differs")
    for row in report["tools"].values():
        read_receipt(row)
    require(report["tools"]["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256, "Loader-alias QEMU release differs")
    output = Path(report["output"])
    require(output.is_absolute() and report["artifact_files"] == matrix.artifacts(output), "Loader-alias artifact inventory changed")
    variants = {}
    for name, value in report["variants"].items():
        require(roles.strict_json(read_receipt(value["report"])) == value["result"] and
                value["report"]["path"] == str(output / "variants" / name / "variant.json") and
                value["result"]["variant"] == name, "Loader-alias variant report changed")
        variants[name] = alias.verify_variant(value["result"], built, observer, candidate)
    frozen = report["all_images_and_inputs_frozen_monotonic_ns"]
    require(type(frozen) is int and frozen > max(v["image_frozen_monotonic_ns"] for v in variants.values()),
            "Loader-alias freeze predates variants")
    with tempfile.TemporaryDirectory(prefix="runtime102-alias-readback-") as temporary:
        for row in report["results"]:
            case = row["case"]
            verify_case(row, output / case["name"], Path(temporary) / case["name"], variants[case["refusal"]],
                        frozen, candidate, matrix, observer, report["tools"]["qemu"]["path"])
    require(report["artifact_files"] == matrix.artifacts(output), "Loader-alias replay changed original artifacts")
    for row in inputs.values():
        read_receipt(row)
    for row in (selection["runtime_report"], selection["baseline_selection"]["baseline_report"]):
        read_receipt(row)
    return dict(status="PASS", saved_cases=4, saved_variants=2, complete_original_alias_observations_rechecked=True,
        unaligned_nonoperand_file_bytes_rechecked=True, replay_source_and_sealed_input_journal_rechecked=True,
        original102_native_objects_rechecked=True, all_four_stack_proofs_per_variant_rechecked=True,
        new_guest_executions=0, new_native_host_calls=0, new_native_compiler_executions=0,
        new_boot_assembler_executions=0, new_linker_executions=0, new_elf_converter_executions=0)


def parser():
    result = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime-report", "qemu", "qemu-binary", "output", "verify-report"):
        result.add_argument("--" + name, type=Path)
    return result


def run_case(directory, case, variant, frozen, candidate, matrix, observer, qemu):
    directory.mkdir()
    result = dict(status="FAIL", case=case, runtime_image=variant["executable"]["image"])
    try:
        program = matrix.support.user_program(directory / "program", frozen, "a")
        fixture = matrix.support.make_disk(directory / "disk", program, 1024, frozen)
        before = Path(fixture["image"]).read_bytes()
        result.update(program=program, fixture=fixture, disk_before_sha256=candidate.sha(before))
        candidate.write_json(directory / "report.json", result)
        machine = matrix.support.run_machine(directory, case["board"], 64, qemu, variant, fixture, readonly=True)
        result["machine"] = machine
        candidate.write_json(directory / "report.json", result)
        observed = observer.observe(directory, variant, fixture, machine, alias.CATALOG[case["refusal"]])
        after = Path(fixture["image"]).read_bytes()
        require(after == before, "Loader-alias backing disk changed")
        result.update(status="PASS", observations=matrix.json_value(observed), disk_unchanged=True,
            disk_after_sha256=candidate.sha(after), backing_disk_bytes_compared=len(after))
        candidate.write_json(directory / "observations.json", result["observations"])
    except BaseException as error:
        result.update(status="FAIL", error=repr(error))
        raise
    finally:
        candidate.write_json(directory / "report.json", result)
    return dict(case=case, result=matrix.json_value(result), case_report=identity(directory / "report.json"),
        machine_binding=matrix.machine_binding(directory, case, machine, variant, fixture, qemu, None))


def main(argv=None):
    args = parser().parse_args(argv)
    if args.verify_report:
        require(not any((args.runtime_report, args.qemu, args.qemu_binary, args.output)), "Loader-alias replay arguments conflict")
        print(json.dumps(verify(args.verify_report), sort_keys=True))
        return
    require(all((args.runtime_report, args.qemu, args.qemu_binary, args.output)), "Missing loader-alias guest argument")
    candidate, matrix, built, observer, selection = alias.select(args.runtime_report)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), runtime_report=selection["runtime_report"],
        original_image=built["executable"]["image"], selection=selection, variants={}, results=[],
        runtime_qualified=False, default_profile_changed=False, full_runtime_consumer_matrix_qualified=False,
        full_alias4_matrix_qualified=False, full_linux_acceptance="HOLD", candidate_native_objects=102,
        test_only_caller_variants=True, original_observer_body_reused=True, standard_caller_binding_claimed=False,
        native_implementation_changed=False, live_guest_memory_modified=False, live_cpu_control_state_modified=False,
        initial_frame_release_qualified=False, general_recovery_or_smp_claimed=False,
        historical_reports_rewritten=False, validator_functions_replaced=False, privileged_host_calls=0,
        new_native_compiler_executions=0, new_boot_assembler_executions=0, new_linker_executions=0,
        new_elf_converter_executions=0)
    def save():
        candidate.write_json(output / "report.json", report)
    try:
        inputs = sources(candidate, matrix, built, observer)
        tools = {name: identity(matrix.legacy.executable(name)) for name in ("as", "ld", "objdump")}
        tools.update({name: built["tools"][name] for name in ("cc", "objcopy")})
        require(tools["ld"] == built["tools"]["ld"], "User-program linker differs from retained runtime linker")
        tools.update({name: identity(matrix.fixture_tools.executable(name)) for name in ("mke2fs", "debugfs", "e2fsck")})
        tools.update(python=identity(sys.executable), qemu=identity(args.qemu), qemu_binary=identity(args.qemu_binary))
        require(set(tools) == TOOLS and tools["qemu_binary"]["sha256"] == matrix.legacy.QEMU_SHA256,
                "Loader-alias tool inventory or QEMU binary differs")
        for row in tools.values():
            read_receipt(row)
        commands = []
        version = candidate.command(output, "qemu-version", [tools["qemu"]["path"], "--version"], commands).decode()
        require("10.0.13" in version, "Loader-alias QEMU version differs")
        report.update(source_inputs=inputs, input_snapshots=candidate.save_inputs(output, inputs), tools=tools, commands=commands)
        for name in alias.CATALOG:
            path = output / "variants" / name
            variant = alias.build_variant(path, name, built, observer, candidate)
            report["variants"][name] = dict(result=variant, report=identity(path / "variant.json"))
            for count in ("new_boot_assembler_executions", "new_linker_executions", "new_elf_converter_executions"):
                report[count] += variant[count]
            save()
        frozen = time.monotonic_ns()
        report["all_images_and_inputs_frozen_monotonic_ns"] = frozen
        save()
        for case in alias.cases():
            variant = report["variants"][case["refusal"]]["result"]
            report["results"].append(run_case(output / case["name"], case, variant, frozen,
                                             candidate, matrix, observer, tools["qemu"]["path"]))
            save()
            print(case["name"] + " PASS", flush=True)
        require(sources(candidate, matrix, built, observer) == inputs, "Loader-alias sources changed during execution")
        report.update(status="PASS", boots=4, actual_native_retirement_calls=6, native_successes=2, native_refusals=4,
            native_statuses_exercised=[0, 6, 17], actual_syscalls=0, completed_returns=0,
            actual_user_page_allocations=24, actual_page_frees=0, initialized_code_data_bytes_compared=81920,
            opaque_stack_pages=4, user_program_assembler_executions=4,
            full_alias4_matrix_qualified=True, artifact_files=matrix.artifacts(output))
        report["saved_replay"] = verify(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), full_alias4_matrix_qualified=False, artifact_files=matrix.artifacts(output))
        raise
    finally:
        save()
    print(json.dumps({key: report[key] for key in ("status", "boots", "actual_native_retirement_calls",
        "native_successes", "native_refusals", "actual_syscalls", "candidate_native_objects",
        "full_alias4_matrix_qualified")}, sort_keys=True))


if __name__ == "__main__":
    main()
