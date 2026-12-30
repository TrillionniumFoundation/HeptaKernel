#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build or adopt the 104-object HIA cold-memory kernel through original gates.

This entry produces a verified build. Guest execution and installation retain
separate receipts; selecting this entry never changes the scope of an ancestor.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import uuid

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Production entry requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import qualify_hia_cold_memory_runtime_v1 as pipeline

SCHEMA = "heptakernel.production-kernel-entry.v2"
BUILD_SCHEMA = "heptakernel.disk-init-memory-commit-runtime-build.v1"
BUILDER = "tools/build_disk_init_memory_commit_runtime_v1.py"
BASELINE_ENTRY = "tools/ensure_hia_production_boot_v1.py"
BASELINE_BUILD_TIMEOUT = 14400
OWN = ("Makefile", "tools/ensure_hia_production_boot_v2.py", "tools/hia_production_boot_v2.mk",
       "tests/test_hia_production_boot_v2.py", "docs/production-kernel-entry-v2.md",
       BASELINE_ENTRY, "tools/hia_production_boot_v1.mk", *pipeline.OWN)
BUILD_STAGES = ("verify-baseline102", "verify-toolchains", "paging-component",
                "paging-component-replay", "compose-runtime103", "memory-component",
                "memory-component-replay", "compose-runtime104")
GUEST_STAGES = {stem + str(number) for number in (103, 104)
                for stem in ("binding-controls", "data-controls", "execution", "replay")}
identity, checked, read, save = pipeline.identity, pipeline.checked, pipeline.read, pipeline.save


def sources():
    return {name: identity(ROOT / name) for name in sorted(set(OWN))}


def options(output, toolchain_report):
    baseline = output / "baseline102/report.json"
    tools = Path(toolchain_report) if toolchain_report else output / "baseline102/toolchains/report.json"
    return dict(target="memory", baseline_entry_report=str(baseline), toolchain_report=str(tools),
                paging_component_report=None, paging_component_replay_report=None,
                memory_component_report=None, memory_component_replay_report=None,
                qemu="", qemu_binary="")


def build_specifications(output, toolchain_report=None):
    """Retain original build stages; all guest qualification is an explicit target."""
    output = Path(output)
    if toolchain_report is not None:
        toolchain_report = Path(toolchain_report).resolve()
    args = ["--output", output / "baseline102"]
    if toolchain_report:
        args += ["--toolchain-report", toolchain_report]
    yield pipeline.specification("build-baseline102", BASELINE_ENTRY, args, BASELINE_BUILD_TIMEOUT)
    sequence = []
    for spec in pipeline.plans(output / "composition", options(output, toolchain_report)):
        name = spec["stage"]
        if name in BUILD_STAGES:
            assert len(sequence) < len(BUILD_STAGES) and name == BUILD_STAGES[len(sequence)], "original build order changed"
            sequence.append(name)
            yield spec
        else:
            assert name in GUEST_STAGES, ("unreviewed pipeline stage", name)
    assert tuple(sequence) == BUILD_STAGES, "complete original build sequence required"


def selected_image(path):
    """Cross-bind selection metadata after the original recursive verifier ran."""
    before = identity(path)
    built = read(path)
    assert built["schema"] == BUILD_SCHEMA and built["status"] == "BUILT"
    assert Path(built["output"]) / "report.json" == Path(path)
    assert built["native_linked_object_count"] == 104
    assert built["inventory_extension"]["current_native_objects"] == 104
    assert built["executable"]["sealed_inputs"]["objects"] == 104
    assert built["runtime_qualified"] is False and built["default_runtime_installed"] is False
    assert built["guest_executions"] == built["hia_compiler_invocations"] == built["new_native_calls"] == 0
    assert built["full_linux_acceptance"] == "HOLD"
    kernel = {key: built["executable"][key] for key in ("linked", "image")}
    for row in kernel.values():
        checked(row)
    assert identity(path) == before
    return dict(composition_report=before, kernel=kernel, native_objects=104,
                baseline103_report=built["baseline_report"], component_report=built["component_report"],
                component_replay=built["component_saved_replay"])


def expected_commands(output, report):
    if report["mode"] == "adopted":
        assert report["requested_toolchain_report"] is None
        return [pipeline.specification("verify-runtime104", BUILDER,
                                       ["--verify-only", report["composition_report"]["path"]], pipeline.DEEP_VERIFICATION_TIMEOUT)]
    assert report["mode"] == "fresh"
    row = report["requested_toolchain_report"]
    return list(build_specifications(output, None if row is None else checked(row)))


def check_commands(output, report):
    expected = expected_commands(output, report)
    assert len(report["commands"]) == len(expected)
    for spec, observed in zip(expected, report["commands"], strict=True):
        assert all(observed[key] == value for key, value in spec.items())
        assert observed["cwd"] == str(ROOT) and observed["environment"] == pipeline.stage_environment(output)
        assert observed["exit"] == 0 and observed["process_group_stopped"] is True
        assert observed["start_new_session"] is True and type(observed["pid"]) is int and observed["pid"] > 0
        assert observed["error"] is None and observed["cleanup_error"] is None and observed["timed_out"] is False
        for stream in ("stdout", "stderr"):
            assert checked(observed[stream]) == output / (spec["stage"] + "." + stream)


def check_report(path):
    path = Path(path).resolve()
    report = read(path)
    assert report["schema"] == SCHEMA and report["status"] == "BUILT"
    output = Path(report["output"])
    assert path == output / "report.json" and not output.is_relative_to(ROOT)
    assert report["python"] == identity(pipeline.PYTHON)
    assert report["source_inputs"] == sources()
    for name, row in report["source_inputs"].items():
        copied = output / "inputs" / name
        assert copied.read_bytes() == (ROOT / name).read_bytes()
        assert identity(copied)["sha256"] == row["sha256"]
    check_commands(output, report)
    composition = checked(report["composition_report"])
    if report["mode"] == "fresh":
        assert composition == output / "composition/runtime104/report.json"
    assert all(report[key] == value for key, value in selected_image(composition).items())
    assert report["runtime_qualified"] is False and report["guest_execution_requested"] is False
    assert report["default_runtime_installed"] is False and report["full_linux_acceptance"] == "HOLD"
    assert report["new_guest_executions"] == 0
    return report


def verify(path, destination=None):
    """Run the complete original104 readback in its own process and retain it."""
    path = Path(path).resolve()
    original = identity(path)
    report = check_report(path)
    if destination is None:
        destination = Path(report["output"]) / "readbacks" / uuid.uuid4().hex
    destination = pipeline.fresh(Path(destination).resolve())
    receipt = dict(schema=SCHEMA + ".verification", status="RUNNING", output=str(destination),
                   source_report=original, commands=[], new_hia_compilers=0,
                   new_native_subject_calls=0, new_guest_executions=0, full_linux_acceptance="HOLD")
    save(destination / "report.json", receipt)
    try:
        spec = pipeline.specification("verify-runtime104", BUILDER,
                                      ["--verify-only", checked(report["composition_report"])], pipeline.DEEP_VERIFICATION_TIMEOUT)
        pipeline.execute(destination, receipt, spec)
        assert check_report(path) == report and identity(path) == original
        receipt.update(status="PASS", native_objects=104, kernel=report["kernel"])
    except BaseException as error:
        receipt.update(status="FAIL", error=repr(error))
        raise
    finally:
        save(destination / "report.json", receipt)
    return receipt


def ensure(output, *, toolchain_report=None, adopt_build_report=None):
    output = Path(output).resolve()
    assert not (toolchain_report and adopt_build_report), "fresh toolchains and adoption are distinct modes"
    assert not output.is_relative_to(ROOT), "production output must be outside the source checkout"
    if output.exists():
        report = check_report(output / "report.json")
        if adopt_build_report:
            assert report["mode"] == "adopted" and report["composition_report"] == identity(adopt_build_report)
        if toolchain_report:
            assert report["mode"] == "fresh" and report["requested_toolchain_report"] == identity(toolchain_report)
        verify(output / "report.json")
        return report
    output = pipeline.fresh(output)
    report = dict(schema=SCHEMA, status="BUILDING", output=str(output),
                  mode="adopted" if adopt_build_report else "fresh", commands=[],
                  python=identity(pipeline.PYTHON), source_inputs=sources(),
                  requested_toolchain_report=None if toolchain_report is None else identity(toolchain_report),
                  runtime_qualified=False, guest_execution_requested=False, new_guest_executions=0,
                  default_runtime_installed=False, full_linux_acceptance="HOLD")
    for name in report["source_inputs"]:
        copied = output / "inputs" / name
        copied.parent.mkdir(parents=True, exist_ok=True)
        copied.write_bytes((ROOT / name).read_bytes())
        copied.chmod((ROOT / name).stat().st_mode & 0o777)
    save(output / "report.json", report)
    try:
        verified_composition = None
        if adopt_build_report:
            selected = Path(adopt_build_report).resolve()
            verified_composition = identity(selected)
            pipeline.execute(output, report, pipeline.specification("verify-runtime104", BUILDER,
                                                                   ["--verify-only", selected], pipeline.DEEP_VERIFICATION_TIMEOUT))
            assert identity(selected) == verified_composition, "adopted composition changed during verification"
        else:
            for spec in build_specifications(output, toolchain_report):
                row = pipeline.execute(output, report, spec)
                if spec["stage"] == "memory-component-replay":
                    replay = output / "composition/memory-component-replay.json"
                    assert not replay.exists()
                    raw = checked(row["stdout"]).read_bytes()
                    assert json.loads(raw)["status"] == "PASS"
                    replay.write_bytes(raw)
            selected = output / "composition/runtime104/report.json"
        assert report["source_inputs"] == sources(), "entry inputs changed during construction"
        selection = selected_image(selected)
        if verified_composition is not None:
            assert selection["composition_report"] == verified_composition, "selection differs from verified composition"
        report.update(selection, status="BUILT")
        save(output / "report.json", report)
        check_report(output / "report.json")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save(output / "report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify-only", type=Path)
    reuse = parser.add_mutually_exclusive_group()
    reuse.add_argument("--toolchain-report", type=Path)
    reuse.add_argument("--adopt-build-report", type=Path)
    parser.add_argument("--verification-output", type=Path)
    args = parser.parse_args()
    if args.verify_only:
        assert args.toolchain_report is None and args.adopt_build_report is None
        result = verify(args.verify_only, args.verification_output)
    else:
        assert args.verification_output is None
        result = ensure(args.output, toolchain_report=args.toolchain_report, adopt_build_report=args.adopt_build_report)
    print(json.dumps({key: result[key] for key in ("schema", "status", "output", "native_objects", "new_guest_executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
