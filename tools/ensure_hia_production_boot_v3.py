#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build or adopt runtime105 through the original HIA component and image gates.

This entry binds a build and the current Makefile. Guest qualification and
installation remain separate; no ancestor report is rewritten or relabeled.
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
import ensure_hia_production_boot_v2 as previous

pipeline = previous.pipeline
identity, checked, read, save = pipeline.identity, pipeline.checked, pipeline.read, pipeline.save
SCHEMA = "heptakernel.production-kernel-entry.v3"
BUILD_SCHEMA = "heptakernel.disk-init-user-entry-runtime-build.v1"
BUILDER = "tools/build_disk_init_user_entry_runtime_v1.py"
BASELINE_ENTRY = "tools/ensure_hia_production_boot_v2.py"
COMPONENT = "tests/test_disk_init_user_entry_v1.py"
SAVED_CONTROLS = "tests/test_disk_init_user_entry_saved_controls_v1.py"
RUNNER = "tools/run_disk_init_user_entry_runtime_v1.py"
BASELINE_BUILD_TIMEOUT = 28800
BUILD_STAGES = ("build-baseline104", "user-entry-component", "user-entry-component-replay",
                "user-entry-saved-controls", "compose-runtime105")
OWN = (*previous.OWN, "tools/ensure_hia_production_boot_v3.py", "tools/hia_production_boot_v3.mk",
       "tests/test_hia_production_boot_v3.py", "docs/production-kernel-entry-v3.md",
       "tools/hia_production_boot_v2.mk", BUILDER, COMPONENT, SAVED_CONTROLS, RUNNER,
       "tools/disk_init_user_entry_runtime_provider_v1.py",
       "tests/disk_init_user_entry_runtime_observer_v1.py",
       "tools/author_disk_init_user_entry_runner_v1.py")
SAVED_RESULT = dict(status="PASS", observations=742, protected_observations=26, incorrect_variants=8,
                    new_hia_compilers=0, new_native_subject_calls=0, new_guest_executions=0)
CONTROL_NAMES = ("retained-final-step-removed", "retained-group-renamed", "protected-refusal-removed",
                 "protected-refusal-duplicated", "fault-witness-removed", "compiled-control-duplicated",
                 "ordinary-case-removed", "ordinary-case-duplicated", "unlisted-runtime-byte-changed")


def sources():
    return {name: identity(ROOT / name) for name in sorted(set(OWN))}


def fresh_inputs(output, toolchain_report=None):
    """Read the original104 entry only in fresh mode, after its CLI succeeded."""
    output = Path(output)
    path = output / "baseline104/report.json"
    before = identity(path)
    baseline = previous.check_report(path)
    assert baseline["schema"] == previous.SCHEMA and baseline["native_objects"] == 104
    assert baseline["mode"] == "fresh"
    composition = checked(baseline["composition_report"])
    assert composition == output / "baseline104/composition/runtime104/report.json"
    tools = (Path(toolchain_report).resolve() if toolchain_report else
             output / "baseline104/baseline102/toolchains/report.json")
    assert tools.name == "report.json"
    tool_identity = identity(tools)
    assert baseline["requested_toolchain_report"] == (tool_identity if toolchain_report else None)
    restored = read(tools)
    assert restored["schema"] == "heptakernel.production-runtime-toolchain-restoration.v1"
    assert restored["status"] == "PASS"
    argv = restored["runtime_builder_argv"]
    assert type(argv) is list and len(argv) == 26 and len(set(argv[::2])) == 13
    assert all(type(value) is str and value for value in argv)
    assert all(Path(value).is_absolute() for value in argv[1::2])
    roles = dict(zip(argv[::2], argv[1::2], strict=True))
    assert "--core-compiler" in roles and "--disjoint-compiler-dir" in roles
    assert identity(path) == before and identity(tools) == tool_identity
    return dict(baseline_entry_report=before, baseline104_report=baseline["composition_report"],
                toolchain_report=tool_identity, runtime_builder_argv=argv), roles


def build_specifications(output, toolchain_report=None):
    """Yield lazily so the native compiler paths come from the completed104 chain."""
    output = Path(output)
    toolchain_report = None if toolchain_report is None else Path(toolchain_report).resolve()
    arguments = ["--output", output / "baseline104"]
    if toolchain_report:
        arguments += ["--toolchain-report", toolchain_report]
    yield pipeline.specification("build-baseline104", BASELINE_ENTRY, arguments, BASELINE_BUILD_TIMEOUT)
    inputs, roles = fresh_inputs(output, toolchain_report)
    component = output / "user-entry-component/report.json"
    yield pipeline.specification("user-entry-component", COMPONENT,
        ["--core-compiler", roles["--core-compiler"], "--disjoint-compiler-dir", roles["--disjoint-compiler-dir"],
         "--output", component.parent])
    yield pipeline.specification("user-entry-component-replay", COMPONENT, ["--verify-only", component], 300)
    yield pipeline.specification("user-entry-saved-controls", SAVED_CONTROLS,
        ["--report", component, "--output", output / "user-entry-saved-controls"], 300)
    yield pipeline.specification("compose-runtime105", BUILDER,
        ["--baseline-report", checked(inputs["baseline104_report"]), "--component-report", component,
         "--output", output / "runtime105"], pipeline.DEEP_VERIFICATION_TIMEOUT)


def selected_image(path):
    """Cross-bind selection metadata; the original105 CLI remains authoritative."""
    path = Path(path).resolve()
    before = identity(path)
    built = read(path)
    assert built["schema"] == BUILD_SCHEMA and built["status"] == "BUILT"
    assert Path(built["output"]) == path.parent and path.name == "report.json"
    assert built["native_linked_object_count"] == 105
    extension = built["inventory_extension"]
    assert extension["current_native_objects"] == 105 and extension["original_native_objects"] == 104
    assert extension["added_native_objects"] == 1
    assert extension["appended_export"] == "native_disk_init_user_entry_state"
    assert built["executable"]["sealed_inputs"]["objects"] == 105
    assert built["runtime_qualified"] is False and built["default_runtime_installed"] is False
    assert built["guest_executions"] == built["hia_compiler_invocations"] == built["new_native_calls"] == 0
    assert built["full_linux_acceptance"] == "HOLD"
    kernel = {key: built["executable"][key] for key in ("linked", "image")}
    for row in kernel.values():
        checked(row)
    for key in ("baseline_report", "component_report", "component_native_report", "component_replay_evidence"):
        checked(built[key])
    assert identity(path) == before
    return dict(composition_report=before, kernel=kernel, native_objects=105,
                baseline104_report=built["baseline_report"], component_report=built["component_report"],
                component_native_report=built["component_native_report"],
                component_replay=built["component_replay_evidence"])


def expected_commands(output, report):
    if report["mode"] == "adopted":
        assert report["requested_toolchain_report"] is None and report["fresh_chain"] is None
        assert report["component_saved_controls"] is None
        return [pipeline.specification("verify-runtime105", BUILDER,
            ["--verify-only", checked(report["composition_report"])], pipeline.DEEP_VERIFICATION_TIMEOUT)]
    assert report["mode"] == "fresh"
    requested = report["requested_toolchain_report"]
    return list(build_specifications(output, None if requested is None else checked(requested)))


def check_commands(output, report):
    expected = expected_commands(output, report)
    assert len(report["commands"]) == len(expected)
    for spec, observed in zip(expected, report["commands"], strict=True):
        assert all(observed[key] == value for key, value in spec.items())
        assert observed["cwd"] == str(ROOT) and observed["environment"] == pipeline.stage_environment(output)
        assert observed["exit"] == 0 and observed["process_group_stopped"] is True
        assert observed["start_new_session"] is True and type(observed["pid"]) is int and observed["pid"] > 0
        assert observed["error"] is None and observed["cleanup_error"] is None and observed["timed_out"] is False
        assert type(observed["duration_monotonic_ns"]) is int and observed["duration_monotonic_ns"] >= 0
        for stream in ("stdout", "stderr"):
            assert checked(observed[stream]) == output / (spec["stage"] + "." + stream)


def check_fresh_chain(output, report):
    requested = report["requested_toolchain_report"]
    inputs, _ = fresh_inputs(output, None if requested is None else checked(requested))
    assert report["fresh_chain"] == inputs
    assert report["baseline104_report"] == inputs["baseline104_report"]
    assert checked(report["composition_report"]) == output / "runtime105/report.json"
    assert checked(report["component_report"]) == output / "user-entry-component/report.json"
    replay = next(row for row in report["commands"] if row["stage"] == "user-entry-component-replay")
    assert read(checked(replay["stdout"])) == SAVED_RESULT
    assert checked(replay["stderr"]).read_bytes() == b""
    controls_path = checked(report["component_saved_controls"])
    assert controls_path == output / "user-entry-saved-controls/report.json"
    controls = read(controls_path)
    assert controls["status"] == "PASS" and controls["original"] == report["component_report"]
    assert controls["positive_replay"] == SAVED_RESULT and controls["control_count"] == 9
    assert [row["name"] for row in controls["controls"]] == list(CONTROL_NAMES)
    assert all(row["rejected"] is True for row in controls["controls"])
    for row in controls["controls"]:
        checked(row["report"])
    assert all(controls[key] == 0 for key in ("new_hia_compilers", "new_native_subject_calls", "new_guest_executions"))


def check_report(path):
    path = Path(path).resolve()
    report = read(path)
    assert report["schema"] == SCHEMA and report["status"] == "BUILT"
    output = Path(report["output"])
    assert output.is_absolute() and output.resolve() == output
    assert path == output / "report.json" and not output.is_relative_to(ROOT)
    assert report["python"] == identity(pipeline.PYTHON)
    assert report["source_inputs"] == sources()
    for name, row in report["source_inputs"].items():
        copied = output / "inputs" / name
        assert copied.read_bytes() == (ROOT / name).read_bytes()
        assert identity(copied)["sha256"] == row["sha256"]
    check_commands(output, report)
    selection = selected_image(checked(report["composition_report"]))
    assert all(report[key] == value for key, value in selection.items())
    if report["mode"] == "fresh":
        check_fresh_chain(output, report)
    assert report["runtime_qualified"] is False and report["guest_execution_requested"] is False
    assert report["default_runtime_installed"] is False and report["full_linux_acceptance"] == "HOLD"
    assert report["new_guest_executions"] == 0
    assert report["original_reports_rewritten"] is False
    assert report["ancestor_entry_revalidation_required"] is (report["mode"] == "fresh")
    return report


def verify(path, destination=None):
    """Retain an isolated original105 readback without changing the entry report."""
    path = Path(path).resolve()
    before = identity(path)
    report = check_report(path)
    if destination is None:
        destination = Path(report["output"]) / "readbacks" / uuid.uuid4().hex
    destination = pipeline.fresh(Path(destination).resolve())
    receipt = dict(schema=SCHEMA + ".verification", status="RUNNING", output=str(destination),
                   source_report=before, commands=[], new_hia_compilers=0,
                   new_native_subject_calls=0, new_guest_executions=0, full_linux_acceptance="HOLD")
    save(destination / "report.json", receipt)
    try:
        pipeline.execute(destination, receipt, pipeline.specification("verify-runtime105", BUILDER,
            ["--verify-only", checked(report["composition_report"])], pipeline.DEEP_VERIFICATION_TIMEOUT))
        assert check_report(path) == report and identity(path) == before
        receipt.update(status="PASS", native_objects=105, kernel=report["kernel"])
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
                  fresh_chain=None, component_saved_controls=None,
                  runtime_qualified=False, guest_execution_requested=False, new_guest_executions=0,
                  default_runtime_installed=False, original_reports_rewritten=False,
                  ancestor_entry_revalidation_required=not bool(adopt_build_report), full_linux_acceptance="HOLD")
    for name in report["source_inputs"]:
        copied = output / "inputs" / name
        copied.parent.mkdir(parents=True, exist_ok=True)
        copied.write_bytes((ROOT / name).read_bytes())
        copied.chmod((ROOT / name).stat().st_mode & 0o777)
    save(output / "report.json", report)
    try:
        before = None
        if adopt_build_report:
            selected = Path(adopt_build_report).resolve()
            before = selected_image(selected)
            pipeline.execute(output, report, pipeline.specification("verify-runtime105", BUILDER,
                ["--verify-only", selected], pipeline.DEEP_VERIFICATION_TIMEOUT))
            assert identity(selected) == before["composition_report"], "adopted composition changed during verification"
        else:
            stages = []
            for spec in build_specifications(output, toolchain_report):
                assert spec["stage"] == BUILD_STAGES[len(stages)], "fresh stage order changed"
                pipeline.execute(output, report, spec)
                stages.append(spec["stage"])
            assert tuple(stages) == BUILD_STAGES
            report["fresh_chain"], _ = fresh_inputs(output, toolchain_report)
            report["component_saved_controls"] = identity(output / "user-entry-saved-controls/report.json")
            selected = output / "runtime105/report.json"
        assert report["source_inputs"] == sources(), "entry inputs changed during construction"
        selection = selected_image(selected)
        assert before is None or selection == before, "selection differs from verified composition"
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


if __name__ == "__main__": main()
