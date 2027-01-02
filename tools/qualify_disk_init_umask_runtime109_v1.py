#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose runtime109 from a complete runtime105 in this checkout and run all 45 boots.

Every original reader, component campaign, composer and guest runner executes
in an isolated child. Qualification also requires independent saved semantic
replay. Existing reports and the repository default are never rewritten.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Runtime109 qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import qualify_hia_cold_memory_runtime_v1 as process

SCHEMA = "heptakernel.disk-init-umask-runtime109-pipeline.v1"
BUILD_SCHEMA = "heptakernel.disk-init-umask-runtime109-build.v1"
GUEST_SCHEMA = "heptakernel.disk-init-umask-runtime109-qualification.v1"
BUILDER = "tools/build_disk_init_umask_runtime109_v1.py"
RUNNER = "tools/run_disk_init_umask_runtime109_v1.py"
COMPONENTS = ("initializer", "route", "frame_build", "frame_execution")
INPUTS = ("baseline_report", "toolchain_report", "qemu_restoration",
          *(name + "_report" for name in COMPONENTS))
PROFILES = ("core", "kernel", "views", "subviews", "disjoint", "capture",
            "user-frame", "irq", "vm-views", "user-views", "anoncall", "bootcall", "timercall")
OWN = ("tools/qualify_disk_init_umask_runtime109_v1.py",
       "tests/test_disk_init_umask_runtime109_pipeline_v1.py",
       "tools/qualify_hia_cold_memory_runtime_v1.py", "tools/runtime_build_processes.py")
SCOPE = "runtime109 retained24 and umask19 with separate original105 controls2"
DEEP_TIMEOUT = 14400
identity, checked, read, save = process.identity, process.checked, process.read, process.save


def sources():
    return {name: identity(ROOT / name) for name in OWN}


def component_paths(output, options):
    supplied = [bool(options.get(name + "_report")) for name in COMPONENTS]
    assert all(supplied) or not any(supplied), "supply all four component reports or none"
    defaults = dict(initializer="initializer/host/report.json", route="route/report.json",
                    frame_build="frame/build/report.json", frame_execution="frame/execution.json")
    return {name: Path(options[name + "_report"]) if all(supplied) else Path(output) / defaults[name]
            for name in COMPONENTS}


def component_mode(options):
    return "adopted" if options.get("initializer_report") else "fresh"


def toolchain_roles(options):
    path = Path(options["toolchain_report"])
    restored = read(path)
    assert path.name == "report.json" and restored["output"] == str(path.parent)
    assert restored["schema"] == "heptakernel.production-runtime-toolchain-restoration.v1"
    assert restored["status"] == "PASS" and tuple(restored["profile_order"]) == PROFILES
    argv = restored["runtime_builder_argv"]
    assert type(argv) is list and len(argv) == 26 and len(set(argv[::2])) == 13
    assert all(type(value) is str and value for value in argv)
    assert tuple(argv[::2]) == tuple("--core-compiler" if name == "core" else "--" + name + "-compiler-dir"
                                    for name in PROFILES), "original thirteen-profile ABI required"
    roles = dict(zip(argv[::2], argv[1::2], strict=True))
    for path in roles.values():
        assert Path(path).is_absolute() and str(Path(path).resolve()) == path
    return roles


def qemu_paths(options):
    root = Path(options["qemu_restoration"])
    restored = read(root / "report.json")
    assert restored["schema"] == "heptakernel.hia-qualified-qemu-restoration.v1"
    assert restored["status"] == "RESTORED_QUALIFIED" and restored["output"] == str(root)
    result = dict(qemu=root / "runtime/run-qemu", qemu_binary=root / "runtime/usr/bin/qemu-system-x86_64")
    for name, path in result.items():
        assert identity(path) == {key: restored[name][key] for key in ("path", "bytes", "sha256")}
    return result


def input_identities(options):
    result = {name: identity(options[name]) for name in INPUTS
              if name != "qemu_restoration" and options.get(name)}
    result["qemu_restoration_report"] = identity(Path(options["qemu_restoration"]) / "report.json")
    result.update({name: identity(path) for name, path in qemu_paths(options).items()})
    return result


def baseline_contract(options):
    """Reject another checkout before the original full recursive readback."""
    baseline = read(options["baseline_report"])
    assert baseline["schema"] == "heptakernel.disk-init-user-entry-runtime-build.v1"
    assert baseline["status"] == "BUILT" and baseline["native_linked_object_count"] == 105
    assert baseline["runtime_qualified"] is False and baseline["full_linux_acceptance"] == "HOLD"
    assert baseline["tools"]["python"] == identity(process.PYTHON), "use the baseline's exact Python interpreter"
    assert baseline["source_inputs"], "baseline source closure is missing"
    for name, row in baseline["source_inputs"].items():
        relative = Path(name)
        assert not relative.is_absolute() and relative.parts and ".." not in relative.parts
        assert row["path"] == str(ROOT / relative), "baseline must use this checkout's canonical source root"
        checked(row)
    return baseline


def fresh_output(path, options, *, previous=None):
    output = Path(path).resolve()
    protected = {ROOT, Path(options["qemu_restoration"])}
    protected.update(Path(options[name]).parent for name in INPUTS
                     if name != "qemu_restoration" and options.get(name))
    if previous is not None:
        protected.add(Path(previous))
    assert all(not output.is_relative_to(root) and not root.is_relative_to(output)
               for root in protected), "output overlaps source or input evidence"
    return process.fresh(output)


def plans(output, options):
    output = Path(output)
    parts = component_paths(output, options)
    roles, qemu = toolchain_roles(options), qemu_paths(options)
    spec = process.specification
    rows = [
        spec("guest-source-check", RUNNER, ["--check-sources"], 300),
        spec("baseline105-readback", "tools/build_disk_init_user_entry_runtime_v1.py",
             ["--verify-only", options["baseline_report"]], DEEP_TIMEOUT),
        spec("toolchain-readback", "tools/restore_hia_production_runtime_toolchains_v1.py",
             ["--verify-only", Path(options["toolchain_report"]).parent], 900),
        spec("qemu-readback", "tools/restore_hia_qualified_qemu_v1.py",
             ["--verify-only", options["qemu_restoration"]], 900),
    ]
    if component_mode(options) == "fresh":
        ordinary = ["--core-compiler", roles["--core-compiler"],
                    "--disjoint-compiler-dir", roles["--disjoint-compiler-dir"]]
        rows += [
            spec("initializer-build", "tests/disk_init_fs_umask_boot_v1_build_support.py",
                 [*ordinary, "--output", output / "initializer/build"]),
            spec("initializer-native", "tests/test_disk_init_fs_umask_boot_v1.py",
                 ["--build-report", output / "initializer/build/report.json", "--output", output / "initializer/host"]),
            spec("route-build", "tests/disk_init_umask_frame_v1_build.py",
                 ["--user-views-compiler-dir", roles["--user-views-compiler-dir"], "--output", output / "route"]),
            spec("frame-build", "tests/fs_umask_frame_v1_build_support.py",
                 [*ordinary, "--output", output / "frame/build"]),
            spec("frame-native", "tests/test_fs_umask_frame_v1.py",
                 ["--native-report", parts["frame_build"], "--output", parts["frame_execution"]]),
        ]
    built = output / "build/report.json"
    arguments = ["--baseline-report", options["baseline_report"], "--output", output / "build"]
    for name, path in parts.items():
        arguments += ["--" + name.replace("_", "-") + "-report", path]
    rows += [
        spec("build109", BUILDER, arguments, DEEP_TIMEOUT),
        spec("build109-readback", BUILDER, ["--verify-only", built], DEEP_TIMEOUT),
        spec("guest109", RUNNER, ["--build-report", built, "--qemu", qemu["qemu"],
             "--qemu-binary", qemu["qemu_binary"], "--qemu-restoration", options["qemu_restoration"],
             "--output", output / "guest"], DEEP_TIMEOUT),
        spec("guest109-replay", RUNNER, ["--build-report", built, "--replay", output / "guest/report.json",
             "--output", output / "guest-replay"], DEEP_TIMEOUT),
    ]
    return rows


def exact_count(value, expected):
    assert type(value) is int and value == expected, ("incorrect observed count", value, expected)


def qualification(output, options, *, replay_path=None):
    """Cross-bind original producer, full execution and independent replay."""
    output = Path(output)
    build_path, execution_path = output / "build/report.json", output / "guest/report.json"
    replay_path = Path(replay_path) if replay_path is not None else output / "guest-replay/report.json"
    built, execution, replay = map(read, (build_path, execution_path, replay_path))
    baseline = read(options["baseline_report"])
    assert built["schema"] == BUILD_SCHEMA and built["status"] == "BUILT"
    exact_count(built["native_linked_object_count"], 109)
    assert built["inputs"] == dict(baseline=identity(options["baseline_report"]),
        **{name: identity(path) for name, path in component_paths(output, options).items()})
    assert built["runtime_qualified"] is False and built["full_linux_acceptance"] == "HOLD"
    for field in ("hia_compiler_invocations", "new_native_calls", "guest_executions"):
        exact_count(built[field], 0)
    for field in ("linked", "image"):
        checked(built["executable"][field])
    for report, schema in ((execution, GUEST_SCHEMA), (replay, GUEST_SCHEMA + ".aggregate")):
        assert report["schema"] == schema and report["status"] == "PASS"
        assert report["build_report"] == identity(build_path)
        assert report["runtime_image"] == built["executable"]["image"]
        assert report["unconnected_report"] == identity(options["baseline_report"])
        assert report["unconnected_image"] == baseline["executable"]["image"] != report["runtime_image"]
        exact_count(report["native_linked_object_count"], 109)
        for flag in ("runtime_qualified", "complete_production_matrix_qualified", "bounded_singleton_umask_qualified"):
            assert report[flag] is True
        assert report["default_runtime_installed"] is False and report["full_linux_acceptance"] == "HOLD"
    assert execution["development_filtered"] is False
    exact_count(execution["new_guest_executions"], 45)
    exact_count(execution["retained_case_count"], 24)
    exact_count(execution["positive_and_retained_boots"], 43)
    exact_count(execution["separate_original_bridge_controls"], 2)
    for name, count in (("umask_results", 19), ("unconnected_controls", 2)):
        exact_count(len(execution[name]), count)
        exact_count(len({row["case"]["name"] for row in execution[name]}), count)
    for field, count in (("actual_syscalls", 184), ("completed_returns", 184), ("umask_calls", 104)):
        exact_count(execution["umask_totals"][field], count)
        exact_count(sum(row["observations"][field] for row in execution["umask_results"]), count)
    retained = execution["retained_execution"]
    assert retained["build_report"] == identity(build_path) and retained["runtime_image"] == execution["runtime_image"]
    assert retained["complete_24_case_matrix"] is True
    exact_count(retained["new_guest_executions"], 24)
    exact_count(retained["counts"]["boots"], 24)
    assert execution["all_captured_cases_semantically_replayed"] is True
    assert execution["current_execution_clock_bound"] is True
    assert execution["historical_timestamps_compared_across_clock_domains"] is False
    assert execution["qemu_restoration_report"] == identity(Path(options["qemu_restoration"]) / "report.json")
    assert execution["prefix_transition_observation"]["complete_prefix_matrix"] is True
    exact_count(execution["prefix_transition_observation"]["observed_prefixes"], 16)
    assert replay["execution"] == identity(execution_path)
    assert replay["execution_clock"] == execution["execution_clock"]
    for flag in ("saved_execution_clock_reused", "original_observer_functions_unchanged", "every_captured_case_semantically_replayed"):
        assert replay[flag] is True
    for field, count in (("recorded_guest_executions", 45), ("retained_cases", 24), ("umask_cases", 19),
                         ("negative_controls", 2), ("positive_and_retained_boots", 43),
                         ("new_guest_executions", 0), ("new_native_subject_calls", 0), ("new_hia_compiler_invocations", 0)):
        exact_count(replay[field], count)
    checked(replay["semantic_replay"])
    return dict(build_report=identity(build_path), execution_report=identity(execution_path), replay_report=identity(replay_path),
        kernel={name: built["executable"][name] for name in ("linked", "image")},
        counts=dict(guest_boots=45, retained=24, umask=19, unconnected=2,
                    umask_syscalls=184, umask_returns=184, umask_calls=104, observed_prefixes=16))


def check_frozen(report):
    assert report["python"] == identity(process.PYTHON)
    assert report["source_inputs"] == sources()
    assert report["inputs"] == input_identities(report["options"])
    for name, row in report["source_inputs"].items():
        copy = identity(Path(report["output"]) / "inputs" / name)
        assert (copy["bytes"], copy["sha256"]) == (row["bytes"], row["sha256"])


def check_commands(output, commands, expected):
    assert len(commands) == len(expected)
    for row, spec in zip(commands, expected, strict=True):
        assert all(row[key] == value for key, value in spec.items()), ("stage changed", spec["stage"])
        assert row["cwd"] == str(ROOT) and row["environment"] == process.stage_environment(output)
        assert row["exit"] == 0 and row["process_group_stopped"] is True and row["start_new_session"] is True
        assert type(row["pid"]) is int and row["pid"] > 0
        assert row["error"] is None and row["cleanup_error"] is None and row["timed_out"] is False
        for stream in ("stdout", "stderr"):
            assert checked(row[stream]) == Path(output) / (spec["stage"] + "." + stream)


def run(args):
    options = {name: str(getattr(args, name).resolve()) if getattr(args, name) else None for name in INPUTS}
    component_paths(args.output, options)
    output = fresh_output(args.output, options)
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output), options=options, commands=[],
                  runtime_qualified=False, default_runtime_installed=False, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    try:
        report.update(python=identity(process.PYTHON), source_inputs=sources(), inputs=input_identities(options),
                      component_mode=component_mode(options))
        for name, row in report["source_inputs"].items():
            target = output / "inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(checked(row).read_bytes())
        baseline_contract(options)
        report["plan"] = plans(output, options)
        for spec in report["plan"]:
            report["active_stage"] = spec["stage"]
            check_frozen(report)
            assert report["plan"] == plans(output, options), "frozen stage plan changed"
            process.execute(output, report, spec)
        check_frozen(report)
        check_commands(output, report["commands"], plans(output, options))
        report.update(qualification=qualification(output, options), status="PASS", active_stage=None,
                      runtime_qualified=True, new_guest_executions=45, qualified_scope=SCOPE)
    except BaseException as error:
        report.update(status="FAIL", runtime_qualified=False, error=repr(error))
        raise
    finally:
        save(output / "report.json", report)
    return report


def saved_report(path):
    before = identity(path)
    report = read(path)
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    output = Path(report["output"])
    assert Path(path).resolve() == output / "report.json"
    assert report["runtime_qualified"] is True and report["qualified_scope"] == SCOPE
    assert report["default_runtime_installed"] is False and report["full_linux_acceptance"] == "HOLD"
    exact_count(report["new_guest_executions"], 45)
    check_frozen(report)
    assert report["component_mode"] == component_mode(report["options"])
    assert report["plan"] == plans(output, report["options"])
    check_commands(output, report["commands"], report["plan"])
    assert report["qualification"] == qualification(output, report["options"])
    assert identity(path) == before
    return report, before


def verification_plan(output, recorded):
    old = Path(recorded["output"])
    options = recorded["options"]
    spec = process.specification
    return [
        spec("toolchain-readback", "tools/restore_hia_production_runtime_toolchains_v1.py",
             ["--verify-only", Path(options["toolchain_report"]).parent], 900),
        spec("qemu-readback", "tools/restore_hia_qualified_qemu_v1.py", ["--verify-only", options["qemu_restoration"]], 900),
        spec("build109-readback", BUILDER, ["--verify-only", old / "build/report.json"], DEEP_TIMEOUT),
        spec("guest109-replay", RUNNER, ["--build-report", old / "build/report.json", "--replay", old / "guest/report.json",
             "--output", Path(output) / "guest-replay"], DEEP_TIMEOUT),
    ]


def verify(path, destination):
    path = Path(path).resolve()
    recorded, before = saved_report(path)
    output = fresh_output(destination, recorded["options"], previous=recorded["output"])
    result = dict(schema=SCHEMA + ".verification", status="RUNNING", output=str(output), source_report=before,
        commands=[], plan=verification_plan(output, recorded), new_guest_executions=0,
        new_native_subject_calls=0, new_hia_compiler_invocations=0, runtime_qualified=False,
        default_runtime_installed=False, full_linux_acceptance="HOLD")
    save(output / "report.json", result)
    try:
        for spec in result["plan"]:
            check_frozen(recorded)
            assert result["plan"] == verification_plan(output, recorded)
            process.execute(output, result, spec)
        check_commands(output, result["commands"], verification_plan(output, recorded))
        current = qualification(recorded["output"], recorded["options"], replay_path=output / "guest-replay/report.json")
        assert current["counts"] == recorded["qualification"]["counts"]
        assert saved_report(path) == (recorded, before)
        result.update(status="PASS", runtime_qualified=True, qualification=current, qualified_scope=SCOPE)
    except BaseException as error:
        result.update(status="FAIL", runtime_qualified=False, error=repr(error))
        raise
    finally:
        save(output / "report.json", result)
    return result


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (*INPUTS, "output", "verify_only", "verification_output"):
        parser.add_argument("--" + name.replace("_", "-"), type=Path)
    args = parser.parse_args(argv)
    if args.verify_only:
        if not args.verification_output or args.output or any(getattr(args, name) for name in INPUTS):
            parser.error("--verify-only requires only --verification-output")
    else:
        if args.verification_output or not all(getattr(args, name) for name in INPUTS[:3]) or not args.output:
            parser.error("supply --baseline-report, --toolchain-report, --qemu-restoration and --output")
        supplied = [bool(getattr(args, name + "_report")) for name in COMPONENTS]
        if any(supplied) and not all(supplied):
            parser.error("supply all four component reports or none")
    return args


def main():
    args = arguments()
    result = verify(args.verify_only, args.verification_output) if args.verify_only else run(args)
    print(json.dumps({key: result[key] for key in ("schema", "status", "output", "runtime_qualified", "new_guest_executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
