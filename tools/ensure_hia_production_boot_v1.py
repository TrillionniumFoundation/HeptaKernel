#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore compilers, build the production HIA kernel, or verify saved outputs."""
from __future__ import annotations
import argparse
import contextlib
import json
import os
import stat
import tempfile
from pathlib import Path
import subprocess
import signal
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit("Production kernel builds require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_runtime as baseline
import build_disk_init_anon_config_runtime_v1 as composition
import restore_hia_production_runtime_toolchains_v1 as restoration
import runtime_build_processes as build_processes
SCHEMA = "heptakernel.production-kernel-entry.v1"
PYTHON = Path(sys.executable).resolve()
IDENTITY = baseline.identity
COMPOSITION_TIMEOUT = 7200

def temporary_path(output, *, create=False):
    path = Path(output).resolve() / "temporary"
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    assert not path.is_symlink() and path.resolve() == path and path.is_dir()
    metadata = path.stat()
    assert metadata.st_uid == os.geteuid() and stat.S_IMODE(metadata.st_mode) == 0o700
    return path

@contextlib.contextmanager
def temporary_workspace(output, *, create=False):
    path = temporary_path(output, create=create)
    previous_environment = os.environ.get("TMPDIR")
    previous_cached = tempfile.tempdir
    os.environ["TMPDIR"], tempfile.tempdir = str(path), str(path)
    try:
        yield path
    finally:
        if previous_environment is None:
            os.environ.pop("TMPDIR", None)
        else:
            os.environ["TMPDIR"] = previous_environment
        tempfile.tempdir = previous_cached

def read_json(path):
    return json.loads(Path(path).read_bytes())

def write_json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")

def read_identity(row):
    assert type(row) is dict and set(row) == {"path", "bytes", "sha256"}
    assert IDENTITY(row["path"]) == row, ("input identity changed", row["path"])
    return Path(row["path"]).resolve()

def sources():
    paths = [Path(__file__).resolve(), ROOT / "tools/hia_production_boot_v1.mk",
        ROOT / "tools/restore_hia_production_runtime_toolchains_v1.py",
        Path(build_processes.__file__).resolve(), ROOT / "Makefile"]
    return {str(path.relative_to(ROOT)): IDENTITY(path) for path in paths}

def admitted_toolchains(path):
    path = Path(path).resolve()
    assert path.name == "report.json"
    before = IDENTITY(path)
    restored = restoration.verify(path.parent)
    assert restored["status"] == "RESTORED_READBACK_PASS" and IDENTITY(path) == before
    saved = restored
    argv = saved["runtime_builder_argv"]
    assert type(argv) is list and len(argv) == 26
    assert argv[::2] == ["--" + name for name in baseline.COMPILERS]
    assert all(type(item) is str and item for item in argv)
    assert all(Path(item).is_absolute() for item in argv[1::2])
    assert len(saved["compilers"]) == 13
    return saved

def expected_commands(output, report):
    argv = report["runtime_builder_argv"]
    roles = dict(zip(argv[::2], argv[1::2], strict=True))
    specs = []
    if report["toolchains_created"]:
        assert report["toolchain_report"]["path"] == str(output / "toolchains/report.json")
        specs.append(("restore-toolchains", "tools/restore_hia_production_runtime_toolchains_v1.py",
            ["--output", output / "toolchains"], 600))
    specs.extend([
        ("build-runtime101", "tools/build_disk_init_runtime.py",
            [*argv, "--output", output / "runtime101"], 7200),
        ("qualify-configuration", "tests/test_disk_init_anon_config_v1.py",
            ["--core-compiler", roles["--core-compiler"],
             "--disjoint-compiler-directory", roles["--disjoint-compiler-dir"],
             "--output", output / "configuration"], 1800),
        ("replay-configuration", "tests/test_disk_init_anon_config_v1.py",
            ["--replay", output / "configuration/report.json",
             "--output", output / "configuration-replay.json"], 300),
        ("compose-runtime102", "tools/build_disk_init_anon_config_runtime_v1.py",
            ["--baseline-report", output / "runtime101/report.json",
             "--config-report", output / "configuration/report.json",
             "--config-replay-report", output / "configuration-replay.json",
             "--output", output / "runtime102"], COMPOSITION_TIMEOUT),
    ])
    return [dict(stage=stage, argv=[str(PYTHON), "-I", "-S", "-B",
        str(ROOT / script), *map(str, arguments)], timeout_seconds=timeout)
        for stage, script, arguments, timeout in specs]

def check_commands(output, report):
    expected = expected_commands(output, report)
    assert len(report["commands"]) == len(expected)
    for actual, wanted in zip(report["commands"], expected, strict=True):
        assert all(actual[key] == value for key, value in wanted.items()), ("stage invocation differs", wanted["stage"])
        assert actual["environment"] == {"TMPDIR": str(temporary_path(output))}
        assert actual["cwd"] == str(ROOT) and actual["exit"] == 0
        assert actual["start_new_session"] is True and actual["process_group_stopped"] is True
        assert type(actual["pid"]) is int and actual["pid"] > 0
        assert actual["timed_out"] is False and actual["error"] is None and actual["cleanup_error"] is None
        assert type(actual["duration_monotonic_ns"]) is int and actual["duration_monotonic_ns"] >= 0
        for stream in ("stdout", "stderr"):
            assert actual[stream]["path"] == str(output / (wanted["stage"] + "." + stream))
            read_identity(actual[stream])
    assert report["composition_report"]["path"] == str(output / "runtime102/report.json")
    assert report["baseline_report"]["path"] == str(output / "runtime101/report.json")
    assert report["configuration_report"]["path"] == str(output / "configuration/report.json")
    assert report["configuration_replay"]["path"] == str(output / "configuration-replay.json")

def check_report(report_path, report, built):
    output = Path(report["output"]).resolve()
    assert report_path == output / "report.json" and not output.is_relative_to(ROOT)
    assert report["schema"] == SCHEMA and report["status"] == "BUILT"
    assert report["mode"] in ("fresh", "adopted")
    assert report["temporary_directory"] == str(temporary_path(output))
    assert report["python"] == IDENTITY(PYTHON) and report["source_inputs"] == sources()
    for name, row in report["source_inputs"].items():
        saved = output / "inputs" / name
        assert saved.stat().st_size == row["bytes"]
        assert baseline.sha(saved.read_bytes()) == row["sha256"]
    for cmd in report["commands"]:
        assert cmd["exit"] == 0 and cmd["cwd"] == str(ROOT)
        assert cmd["argv"][:4] == [str(PYTHON), "-I", "-S", "-B"]
        read_identity(cmd["stdout"])
        read_identity(cmd["stderr"])
    if report["mode"] == "fresh":
        restored = admitted_toolchains(read_identity(report["toolchain_report"]))
        assert report["runtime_builder_argv"] == restored["runtime_builder_argv"]
        check_commands(output, report)
    else:
        assert report["toolchain_report"] is None and report["runtime_builder_argv"] is None
        assert report["commands"] == [] and report["toolchains_created"] is False
    read_identity(report["composition_report"])
    assert built["status"] == "BUILT" and built["native_linked_object_count"] == 102
    assert built["inventory_extension"]["current_native_objects"] == 102
    assert built["inventory_extension"]["original_native_objects"] == 101
    config = built["proofs"]["configuration_binding"]
    assert config["initial_header_zero"] and config["new_hia_header_owner"]
    assert config["actual_linked_pointer_identity_bound"] and config["actual_pt_load_bytes_checked"]
    assert report["kernel"] == {key: built["executable"][key] for key in ("linked", "image")}
    assert report["baseline_report"] == built["baseline_report"]
    assert report["configuration_report"] == built["component_report"]
    assert report["configuration_replay"] == built["component_saved_replay"]
    assert report["native_objects"] == 102 and report["anonymous_header_initialized_by_hia"] is True
    assert report["runtime_qualified"] is False and report["guest_execution_requested"] is False
    assert report["full_linux_acceptance"] == "HOLD"
    return report

def verify(report_path):
    report_path = Path(report_path).resolve()
    before = IDENTITY(report_path)
    report = read_json(report_path)
    assert report["schema"] == SCHEMA and report["status"] == "BUILT"
    assert report["output"] == str(report_path.parent)
    with temporary_workspace(report_path.parent, create=True):
        if report["mode"] == "fresh":
            check_commands(report_path.parent, report)
        built = composition.verify(read_identity(report["composition_report"]))
        check_report(report_path, report, built)
    assert IDENTITY(report_path) == before
    return report

def command(output, report, stage, script, arguments, timeout):
    stdout, stderr = output / (stage + ".stdout"), output / (stage + ".stderr")
    assert not stdout.exists() and not stderr.exists()
    argv = [str(PYTHON), "-I", "-S", "-B", str(ROOT / script), *map(str, arguments)]
    print(json.dumps(dict(stage=stage, status="STARTED"), sort_keys=True), flush=True)
    temporary = temporary_path(output, create=True)
    environment = {**os.environ, "TMPDIR": str(temporary)}
    started = time.monotonic_ns()
    process, failure, cleanup_error, stopped = None, None, None, False
    previous = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
    def cancelled(number, frame):
        raise InterruptedError("Build stage interrupted by signal " + str(number))
    for number in previous:
        signal.signal(number, cancelled)
    try:
        try:
            with stdout.open("xb") as out, stderr.open("xb") as err:
                try:
                    process = subprocess.Popen(argv, cwd=ROOT, stdout=out, stderr=err,
                        start_new_session=True, env=environment)
                    build_processes.wait_without_reaping(process, timeout)
                except BaseException as error:
                    failure = error
                finally:
                    try:
                        stopped = build_processes.stop_process_group(process)
                    except BaseException as error:
                        cleanup_error = repr(error)
                        if failure is None:
                            failure = error
        except BaseException as error:
            if failure is None:
                failure = error
        row = dict(stage=stage, argv=argv, cwd=str(ROOT), environment={"TMPDIR": str(temporary)},
            timeout_seconds=timeout, start_new_session=True,
            pid=None if process is None else process.pid,
            exit=None if process is None else process.returncode,
            process_group_stopped=stopped, cleanup_error=cleanup_error,
            timed_out=isinstance(failure, subprocess.TimeoutExpired),
            error=None if failure is None else repr(failure),
            duration_monotonic_ns=time.monotonic_ns() - started,
            stdout=IDENTITY(stdout) if stdout.exists() else None,
            stderr=IDENTITY(stderr) if stderr.exists() else None)
        report["commands"].append(row)
        write_json(output / "report.json", report)
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
    if failure is not None:
        print(json.dumps(dict(stage=stage, status="FAILED", stderr=str(stderr)), sort_keys=True), flush=True)
        raise failure
    assert row["exit"] == 0 and stopped, (stage, row["exit"], str(stderr))
    print(json.dumps(dict(stage=stage, status="PASSED"), sort_keys=True), flush=True)

def ensure(args):
    output = args.output.resolve()
    assert not output.is_relative_to(ROOT), "production output must be outside the checkout"
    if output.exists():
        assert (output / "report.json").is_file(), "incomplete output retained; choose a fresh directory"
        saved = verify(output / "report.json")
        if args.adopt_build_report is not None:
            assert saved["mode"] == "adopted" and saved["composition_report"] == IDENTITY(args.adopt_build_report)
        if args.toolchain_report is not None:
            assert saved["mode"] == "fresh" and saved["toolchain_report"] == IDENTITY(args.toolchain_report)
        print(json.dumps(dict(status="VERIFIED", schema=SCHEMA,
            output=str(output), native_objects=102, rebuilt=False), sort_keys=True))
        return saved
    if args.toolchain_report is not None:
        admitted_toolchains(args.toolchain_report)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="BUILDING", output=str(output),
        mode="adopted" if args.adopt_build_report else "fresh",
        temporary_directory=str(output / "temporary"),
        python=IDENTITY(PYTHON), source_inputs=sources(), commands=[],
        toolchain_report=None, runtime_builder_argv=None, toolchains_created=False,
        runtime_qualified=False, guest_execution_requested=False, full_linux_acceptance="HOLD")
    for name, row in report["source_inputs"].items():
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = (ROOT / name).read_bytes()
        assert baseline.sha(raw) == row["sha256"]
        target.write_bytes(raw)
    write_json(output / "report.json", report)
    try:
        with temporary_workspace(output, create=True):
            if args.adopt_build_report is not None:
                built_path = args.adopt_build_report.resolve()
            else:
                if args.toolchain_report is None:
                    toolchains = output / "toolchains"
                    command(output, report, "restore-toolchains",
                        "tools/restore_hia_production_runtime_toolchains_v1.py",
                        ["--output", toolchains], 600)
                    restored_path = toolchains / "report.json"
                    report["toolchains_created"] = True
                else:
                    restored_path = args.toolchain_report.resolve()
                restored = admitted_toolchains(restored_path)
                report["toolchain_report"] = IDENTITY(restored_path)
                report["runtime_builder_argv"] = restored["runtime_builder_argv"]
                argv = restored["runtime_builder_argv"]
                roles = dict(zip(argv[::2], argv[1::2], strict=True))
                original_output = output / "runtime101"
                command(output, report, "build-runtime101", "tools/build_disk_init_runtime.py",
                    [*argv, "--output", original_output], 7200)
                config_output = output / "configuration"
                command(output, report, "qualify-configuration", "tests/test_disk_init_anon_config_v1.py",
                    ["--core-compiler", roles["--core-compiler"],
                     "--disjoint-compiler-directory", roles["--disjoint-compiler-dir"],
                     "--output", config_output], 1800)
                replay_path = output / "configuration-replay.json"
                command(output, report, "replay-configuration", "tests/test_disk_init_anon_config_v1.py",
                    ["--replay", config_output / "report.json", "--output", replay_path], 300)
                composed_output = output / "runtime102"
                command(output, report, "compose-runtime102", "tools/build_disk_init_anon_config_runtime_v1.py",
                    ["--baseline-report", original_output / "report.json",
                     "--config-report", config_output / "report.json",
                     "--config-replay-report", replay_path, "--output", composed_output], COMPOSITION_TIMEOUT)
                built_path = composed_output / "report.json"
            built_before = IDENTITY(built_path)
            built = composition.verify(built_path)
            assert IDENTITY(built_path) == built_before
            report.update(status="BUILT", composition_report=built_before,
                baseline_report=built["baseline_report"],
                configuration_report=built["component_report"],
                configuration_replay=built["component_saved_replay"],
                kernel={key: built["executable"][key] for key in ("linked", "image")},
                native_objects=102, anonymous_header_initialized_by_hia=True)
            write_json(output / "report.json", report)
            check_report(output / "report.json", report, built)
    except BaseException as error:
        report.update(status="FAILED", error=repr(error), retained_for_inspection=True)
        write_json(output / "report.json", report)
        raise
    print(json.dumps(dict(status="BUILT", schema=SCHEMA, output=str(output),
        native_objects=102, mode=report["mode"]), sort_keys=True))
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--output", type=Path)
    selection.add_argument("--verify-only", type=Path)
    reuse = parser.add_mutually_exclusive_group()
    reuse.add_argument("--toolchain-report", type=Path)
    reuse.add_argument("--adopt-build-report", type=Path)
    args = parser.parse_args()
    if args.verify_only is not None:
        if args.toolchain_report is not None or args.adopt_build_report is not None:
            parser.error("--verify-only cannot select new inputs")
        report = verify(args.verify_only)
        print(json.dumps(dict(status="VERIFIED", schema=SCHEMA,
            output=report["output"], native_objects=102, rebuilt=False), sort_keys=True))
    else:
        ensure(args)

if __name__ == "__main__":
    main()
