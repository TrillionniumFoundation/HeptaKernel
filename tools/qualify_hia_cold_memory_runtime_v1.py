#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and qualify the existing cold paging and memory-commit HIA runtimes.

Every existing producer/verifier runs in a separate process. This entry neither
changes the default runtime nor treats an isolated component as guest evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Cold-memory qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import runtime_build_processes as processes

SCHEMA = "heptakernel.cold-memory-runtime-pipeline.v1"
PYTHON = Path(sys.executable).resolve()
DEEP_VERIFICATION_TIMEOUT = 7200
KINDS = {
    "paging": (103, "paging_config"),
    "memory": (104, "memory_commit"),
}
OWN = ("tools/qualify_hia_cold_memory_runtime_v1.py",
       "tools/hia_cold_memory_runtime_v1.mk",
       "tests/test_hia_cold_memory_runtime_pipeline_v1.py",
       "docs/hia-cold-memory-runtime-pipeline-v1.md",
       "tools/runtime_build_processes.py")


def identity(path):
    path = Path(path).resolve(strict=True)
    assert path.is_file(), ("regular input required", str(path))
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        assert key not in value, ("duplicate JSON key", key)
        value[key] = item
    return value


def read(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique_pairs)


def save(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")
    temporary.replace(path)


def checked(row):
    assert type(row) is dict and set(row) == {"path", "bytes", "sha256"}
    assert identity(row["path"]) == row, ("input identity changed", row["path"])
    return Path(row["path"])


def sources():
    return {name: identity(ROOT / name) for name in OWN}


def fresh(path):
    path = Path(path)
    assert path.is_absolute() and path.resolve() == path
    assert not path.is_relative_to(ROOT), "output must be outside source checkout"
    assert not os.path.lexists(path), "retain previous output; choose a fresh directory"
    path.mkdir(parents=True, mode=0o700)
    (path / "temporary").mkdir(mode=0o700)
    return path


def specification(stage, script, arguments, timeout=1800):
    assert type(stage) is str and stage and "/" not in stage
    path = ROOT / script
    return dict(stage=stage, script=script, script_identity=identity(path),
        argv=[str(PYTHON), "-I", "-S", "-B", str(path), *map(str, arguments)],
        timeout_seconds=timeout)


def stage_environment(output):
    # Original disassembly gates require GNU tool diagnostics in the C locale.
    return dict(TMPDIR=str(Path(output) / "temporary"), LANG="C", LC_ALL="C")


def execute(output, report, spec):
    """Retain exact invocations and clean only the process group owned here."""
    output = Path(output)
    stdout, stderr = (output / (spec["stage"] + "." + name) for name in ("stdout", "stderr"))
    assert not stdout.exists() and not stderr.exists()
    temporary = output / "temporary"
    environment = stage_environment(output)
    assert stat.S_IMODE(temporary.stat().st_mode) == 0o700
    assert temporary.stat().st_uid == os.geteuid() and not temporary.is_symlink()
    print(json.dumps(dict(stage=spec["stage"], status="STARTED")), flush=True)
    started = time.monotonic_ns()
    process, failure, cleanup_error, stopped = None, None, None, False
    handlers = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
    def interrupted(number, frame):
        raise InterruptedError("Qualification interrupted by signal " + str(number))
    for number in handlers:
        signal.signal(number, interrupted)
    try:
        try:
            with stdout.open("xb") as out, stderr.open("xb") as err:
                try:
                    process = subprocess.Popen(spec["argv"], cwd=ROOT,
                        env={**os.environ, **environment},
                        stdout=out, stderr=err, start_new_session=True)
                    processes.wait_without_reaping(process, spec["timeout_seconds"])
                except BaseException as error:
                    failure = error
                finally:
                    try:
                        stopped = processes.stop_process_group(process)
                    except BaseException as error:
                        cleanup_error = repr(error)
                        if failure is None:
                            failure = error
        except BaseException as error:
            if failure is None:
                failure = error
        row = dict(spec, cwd=str(ROOT), environment=environment,
            start_new_session=True, pid=None if process is None else process.pid,
            exit=None if process is None else process.returncode,
            process_group_stopped=stopped, cleanup_error=cleanup_error,
            timed_out=isinstance(failure, subprocess.TimeoutExpired),
            error=None if failure is None else repr(failure),
            duration_monotonic_ns=time.monotonic_ns() - started,
            stdout=identity(stdout) if stdout.exists() else None,
            stderr=identity(stderr) if stderr.exists() else None)
        report["commands"].append(row)
        save(output / "report.json", report)
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)
    if failure is not None:
        raise failure
    assert row["exit"] == 0 and stopped, (spec["stage"], row["exit"], str(stderr))
    print(json.dumps(dict(stage=spec["stage"], status="PASSED")), flush=True)
    return row


def selected(target):
    assert target in KINDS
    return ("paging",) if target == "paging" else ("paging", "memory")


def components(output, options):
    paths = {}
    for kind in selected(options["target"]):
        supplied = options.get(kind + "_component_report")
        replay = options.get(kind + "_component_replay_report")
        assert bool(supplied) == bool(replay), "adoption requires component and replay together"
        paths[kind] = dict(adopted=bool(supplied),
            report=Path(supplied) if supplied else output / (kind + "-component/report.json"),
            replay=Path(replay) if replay else output / (kind + "-component-replay.json"))
    return paths


def plans(output, options):
    """Yield lazily: final-image arguments come from the actual completed build."""
    output = Path(output)
    entry_path = Path(options["baseline_entry_report"])
    tools_path = Path(options["toolchain_report"])
    assert tools_path.name == "report.json", "the original restoration report is required"
    yield specification("verify-baseline102", "tools/ensure_hia_production_boot_v1.py",
        ["--verify-only", entry_path], DEEP_VERIFICATION_TIMEOUT)
    entry = read(entry_path)
    assert entry["schema"] == "heptakernel.production-kernel-entry.v1"
    assert entry["status"] == "BUILT" and entry["native_objects"] == 102
    baseline102 = checked(entry["composition_report"])
    baseline101 = read(checked(entry["baseline_report"]))
    yield specification("verify-toolchains", "tools/restore_hia_production_runtime_toolchains_v1.py",
        ["--verify-only", tools_path.parent], 600)
    restored = read(tools_path)
    argv = restored["runtime_builder_argv"]
    assert len(argv) == 26 and len(set(argv[::2])) == 13
    roles = dict(zip(argv[::2], argv[1::2], strict=True))
    core, disjoint = roles["--core-compiler"], roles["--disjoint-compiler-dir"]
    paths = components(output, options)
    for kind in selected(options["target"]):
        number, stem = KINDS[kind]
        component = paths[kind]
        if not component["adopted"]:
            component_output = output / (kind + "-component")
            args = ["--core-compiler", core, "--output", component_output]
            if kind == "paging":
                args += ["--disjoint-compiler-directory", disjoint]
            else:
                original = checked(baseline101["native"]["memory_admit_report"])
                args += ["--disjoint-compiler-dir", disjoint, "--original-report", original]
            yield specification(kind + "-component", "tests/test_disk_init_" + stem + "_v1.py", args)
            if kind == "paging":
                yield specification(kind + "-component-replay", "tests/test_disk_init_paging_config_v1.py",
                    ["--replay", component["report"], "--output", component["replay"]], 300)
            else:
                yield specification(kind + "-component-replay", "tests/test_disk_init_memory_commit_v1.py",
                    ["--verify-report", component["report"]], 300)
        runtime = output / ("runtime" + str(number))
        args = ["--baseline-report", baseline102 if kind == "paging" else output / "runtime103/report.json",
                "--output", runtime]
        if kind == "paging":
            args += ["--config-report", component["report"], "--config-replay-report", component["replay"]]
        else:
            args += ["--component-report", component["report"], "--component-replay-report", component["replay"]]
        yield specification("compose-runtime" + str(number),
            "tools/build_disk_init_" + stem + "_runtime_v1.py", args, DEEP_VERIFICATION_TIMEOUT)
        built = read(runtime / "report.json")
        assert built["status"] == "BUILT" and built["native_linked_object_count"] == number
        image, linked = (checked(built["executable"][key]) for key in ("image", "linked"))
        yield specification("binding-controls" + str(number),
            "tests/test_disk_init_" + stem + "_runtime_binding_v1.py",
            ["--linked", linked, "--image", image, "--output", output / ("binding-controls" + str(number) + ".json")])
        yield specification("data-controls" + str(number),
            "tests/test_disk_init_" + stem + "_runtime_data_v1.py",
            ["--output", output / ("data-controls" + str(number) + ".json")], 300)
        runner = "tools/run_disk_init_" + stem + "_runtime_v1.py"
        execution = output / ("execution" + str(number))
        yield specification("execution" + str(number), runner,
            ["--build-report", runtime / "report.json", "--qemu", options["qemu"],
             "--qemu-binary", options["qemu_binary"], "--suite", "all", "--output", execution], DEEP_VERIFICATION_TIMEOUT)
        yield specification("replay" + str(number), runner,
            ["--aggregate", "--build-report", runtime / "report.json",
             "--execution", execution / "report.json", "--output", output / ("replay" + str(number))], DEEP_VERIFICATION_TIMEOUT)


def qualification(output, options):
    """Cross-bind producer, original semantic replay, image, and actual case counts."""
    rows = {}
    for kind in selected(options["target"]):
        number, stem = KINDS[kind]
        built_path = output / ("runtime" + str(number) + "/report.json")
        execution_path = output / ("execution" + str(number) + "/report.json")
        replay_path = output / ("replay" + str(number) + "/report.json")
        built, execution, replay = map(read, (built_path, execution_path, replay_path))
        base_schema = "heptakernel.disk-init-" + stem.replace("_", "-") + "-runtime-qualification.v1"
        assert built["status"] == "BUILT" and built["native_linked_object_count"] == number
        for report, schema in ((execution, base_schema), (replay, base_schema + ".aggregate")):
            assert report["schema"] == schema and report["status"] == "PASS"
            assert report["build_report"] == identity(built_path)
            assert report["runtime_image"] == built["executable"]["image"]
            assert report["complete_production_matrix_qualified"] is True
            assert report["runtime_qualified"] is True and report["full_linux_acceptance"] == "HOLD"
            assert report["native_linked_object_count"] == number
            assert report["counts"]["boots"] == 24 and report["counts"]["complete_24_case_matrix"] is True
            assert len(report["results"]) == len({(r["suite"], r["case"]["name"]) for r in report["results"]}) == 24
            assert report["all_captured_cases_semantically_replayed"] is True
            assert report["default_runtime_installed"] is False
        assert execution["development_filtered"] is False
        assert execution["selected_suites"] == ["runtime", "anon", "mprotect", "usercopy"]
        assert execution["new_guest_executions"] == 24 and replay["new_guest_executions"] == 0
        assert replay["qualified_observed_guest_boots"] == 24
        assert replay["execution_reports"] == [identity(execution_path)]
        assert execution["counts"] == replay["counts"]
        rows[kind] = dict(native_objects=number, build_report=identity(built_path),
            execution_report=identity(execution_path), replay_report=identity(replay_path),
            kernel={key: built["executable"][key] for key in ("linked", "image")}, counts=replay["counts"])
    return rows


def input_identities(options):
    keys = ("baseline_entry_report", "toolchain_report", "qemu", "qemu_binary",
            "paging_component_report", "paging_component_replay_report",
            "memory_component_report", "memory_component_replay_report")
    return {key: identity(options[key]) for key in keys if options.get(key)}


def check_commands(output, report):
    wanted = list(plans(output, report["options"]))
    assert len(wanted) == len(report["commands"])
    for spec, row in zip(wanted, report["commands"], strict=True):
        assert all(row[key] == value for key, value in spec.items()), ("stage changed", spec["stage"])
        assert row["cwd"] == str(ROOT) and row["environment"] == stage_environment(output)
        assert row["exit"] == 0 and row["process_group_stopped"] is True
        assert row["start_new_session"] is True and type(row["pid"]) is int and row["pid"] > 0
        assert row["error"] is None and row["cleanup_error"] is None and row["timed_out"] is False
        for stream in ("stdout", "stderr"):
            assert checked(row[stream]) == output / (spec["stage"] + "." + stream)


def run(args):
    output = fresh(args.output.resolve())
    options = {key: (str(value.resolve()) if isinstance(value, Path) else value)
               for key, value in vars(args).items() if key not in ("output", "verify_only", "verification_output")}
    paths = components(output, options)
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output), options=options,
        python=identity(PYTHON), source_inputs=sources(), inputs=input_identities(options),
        commands=[], default_runtime_installed=False, full_linux_acceptance="HOLD",
        runtime_qualified=False, component_modes={k: "adopted" if v["adopted"] else "fresh" for k, v in paths.items()})
    for name, row in report["source_inputs"].items():
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())
        assert identity(target)["sha256"] == row["sha256"]
    save(output / "report.json", report)
    try:
        for spec in plans(output, options):
            row = execute(output, report, spec)
            if spec["stage"] == "memory-component-replay":
                assert not paths["memory"]["replay"].exists()
                raw = checked(row["stdout"]).read_bytes()
                assert json.loads(raw)["status"] == "PASS"
                paths["memory"]["replay"].write_bytes(raw)
        assert report["inputs"] == input_identities(options) and report["source_inputs"] == sources()
        check_commands(output, report)
        rows = qualification(output, options)
        report.update(status="PASS", candidates=rows, runtime_qualified=True,
            qualified_scope="complete 24-case cold-memory production matrix per candidate",
            new_guest_executions=24 * len(rows), selected_kernel=rows[options["target"]]["kernel"])
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save(output / "report.json", report)
    return report


def verify(path, destination):
    path = Path(path).resolve()
    original = identity(path)
    report = read(path)
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    output = Path(report["output"])
    assert path == output / "report.json" and not output.is_relative_to(ROOT)
    assert report["python"] == identity(PYTHON) and report["source_inputs"] == sources()
    assert report["inputs"] == input_identities(report["options"])
    for name, row in report["source_inputs"].items():
        assert identity(output / "inputs" / name)["sha256"] == row["sha256"]
    check_commands(output, report)
    assert qualification(output, report["options"]) == report["candidates"]
    assert report["default_runtime_installed"] is False and report["full_linux_acceptance"] == "HOLD"
    assert report["new_guest_executions"] == 24 * len(report["candidates"])
    assert report["runtime_qualified"] is True
    assert report["qualified_scope"] == "complete 24-case cold-memory production matrix per candidate"
    assert report["component_modes"] == {
        kind: "adopted" if row["adopted"] else "fresh"
        for kind, row in components(output, report["options"]).items()}
    assert report["selected_kernel"] == report["candidates"][report["options"]["target"]]["kernel"]
    destination = fresh(Path(destination).resolve())
    receipt = dict(schema=SCHEMA + ".verification", status="RUNNING", output=str(destination),
        source_report=original, commands=[], new_guest_executions=0, new_native_subject_calls=0,
        new_hia_compiler_invocations=0, full_linux_acceptance="HOLD")
    try:
        preflight = plans(output, report["options"])
        for _ in range(2):
            execute(destination, receipt, next(preflight))
        for kind in selected(report["options"]["target"]):
            number, stem = KINDS[kind]
            candidate = report["candidates"][kind]
            script = "tools/run_disk_init_" + stem + "_runtime_v1.py"
            execute(destination, receipt, specification("replay" + str(number), script,
                ["--aggregate", "--build-report", checked(candidate["build_report"]),
                 "--execution", checked(candidate["execution_report"]),
                 "--output", destination / ("replay" + str(number))], DEEP_VERIFICATION_TIMEOUT))
            replay = read(destination / ("replay" + str(number) + "/report.json"))
            assert replay["status"] == "PASS" and replay["counts"] == candidate["counts"]
            assert replay["complete_production_matrix_qualified"] is True and replay["new_guest_executions"] == 0
        assert identity(path) == original
        receipt.update(status="PASS", verified_candidates=len(report["candidates"]))
    except BaseException as error:
        receipt.update(status="FAIL", error=repr(error))
        raise
    finally:
        save(destination / "report.json", receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=tuple(KINDS), default="memory")
    for name in ("baseline-entry-report", "toolchain-report", "qemu", "qemu-binary",
                 "paging-component-report", "paging-component-replay-report",
                 "memory-component-report", "memory-component-replay-report",
                 "output", "verify-only", "verification-output"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.verify_only:
        assert args.verification_output and args.output is None
        assert not any(getattr(args, name) for name in ("baseline_entry_report", "toolchain_report",
            "qemu", "qemu_binary", "paging_component_report", "paging_component_replay_report",
            "memory_component_report", "memory_component_replay_report"))
        result = verify(args.verify_only, args.verification_output)
    else:
        assert all(getattr(args, name) for name in ("baseline_entry_report", "toolchain_report", "qemu", "qemu_binary", "output"))
        assert args.verification_output is None
        assert args.target == "memory" or not any((args.memory_component_report, args.memory_component_replay_report))
        result = run(args)
    print(json.dumps({key: result[key] for key in ("schema", "status", "output", "new_guest_executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
