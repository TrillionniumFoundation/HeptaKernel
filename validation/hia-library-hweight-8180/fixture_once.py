#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fourteen in-process fixtures: eleven retained failures and three selection boundaries."""
from pathlib import Path
from types import SimpleNamespace
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import stat
import subprocess as process_types

ROOT = Path(__file__).resolve().parent
REPO = ROOT / "repo"
INPUTS = ROOT / "execution-inputs.json"
OUT = ROOT / "fixture-output-01"
COMPILER = Path("/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored/ordinary/compiler")
SHA256 = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
MAX_INPUT = 16 * 1024 ** 2


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def read_pin(row):
    path = Path(row["path"])
    need(Path(row["requested_path"]).resolve(strict=True) == path, "Resolved input changed")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size <= MAX_INPUT, "Input shape")
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT + 1)
    after = path.lstat()
    fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(fields(before) == fields(after), "Input changed while reading")
    need(identity(raw) == {key: row[key] for key in ("bytes", "sha256", "git_blob")}
         and stat.S_IMODE(after.st_mode) == row["mode"], "Input identity or mode changed: " + row["role"])
    return raw


def write_new(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o600)


def save_report(report):
    raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    need(len(raw) <= 1024 ** 2, "Fixture report bound")
    temporary = OUT / "report.json.pending"
    write_new(temporary, raw)
    os.replace(temporary, OUT / "report.json")


def snapshot(root):
    rows = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        mode = stat.S_IMODE(path.lstat().st_mode)
        if path.is_symlink():
            rows[rel] = {"symlink": os.readlink(path), "mode": mode}
        elif path.is_dir():
            rows[rel] = {"directory": True, "mode": mode}
        else:
            rows[rel] = {**identity(path.read_bytes()), "mode": mode}
    return rows


def clone_inputs(case, manifest_raw, source_bytes):
    repo = case / "repo"
    repo.mkdir(parents=True, mode=0o700)
    manifest = repo / "compatibility/hia-library-components.json"
    write_new(manifest, manifest_raw)
    for relative, raw in source_bytes.items():
        write_new(repo / relative, raw)
    return repo, manifest


def arguments(manifest, output, compiler=COMPILER, sha256=SHA256, components="crc16,lcm"):
    return ["--manifest", str(manifest), "--compiler", str(compiler),
            "--compiler-sha256", sha256, "--output", str(output),
            "--components", components]


def selection_boundary_cases(module, manifest, report):
    """Exercise only the selector; the tenth row is synthetic identifier data."""
    baseline = json.dumps(manifest, sort_keys=True)
    attempted = []
    def forbidden(*args, **kwargs):
        attempted.append(True)
        raise AssertionError("No Popen is permitted in a selector-only fixture")
    module.subprocess = SimpleNamespace(Popen=forbidden, PIPE=process_types.PIPE)
    selected = module.select_components(manifest, "all")
    expected = ["bitmap-and", "crc16", "crc32", "lcm", "rational",
                "bitrev", "gcd", "int-sqrt", "sw-hweight"]
    need([row["id"] for row in selected] == expected and len(selected) == 9,
         "The complete nine-component selection was not admitted")
    need(not attempted and json.dumps(manifest, sort_keys=True) == baseline,
         "Nine-component selector changed data or attempted a child")
    report["selection_boundaries"].append({"name": "accept-nine-all",
        "result": "EXPECTED_SELECTION", "selected": expected,
        "planned_compiler_calls": 18, "actual_compiler_calls": 0, "Popen_attempts": 0})
    save_report(report)
    extended = {"components": manifest["components"] + [{"id": "selector-only-tenth"}]}
    extended_before = json.dumps(extended, sort_keys=True)
    for name, requested in (
            ("reject-ten-all", "all"),
            ("reject-ten-explicit", ",".join(expected + ["selector-only-tenth"]))):
        error = None
        try:
            module.select_components(extended, requested)
        except ValueError as exc:
            error = str(exc)
        need(error is not None and
             "Select at most nine distinct components per invocation" in error,
             "Ten-component selector did not reject at the selection bound")
        need(not attempted and json.dumps(extended, sort_keys=True) == extended_before
             and json.dumps(manifest, sort_keys=True) == baseline,
             "Ten-component selector changed data or attempted a child")
        report["selection_boundaries"].append({"name": name,
            "result": "EXPECTED_REJECTION", "error": error,
            "selector_only_synthetic_tenth_row": True,
            "actual_compiler_calls": 0, "Popen_attempts": 0})
        save_report(report)


def reject_cases(module, manifest_raw, source_bytes, compiler_raw, report):
    cases = [
        ("wrong-explicit-sha", "Explicit compiler SHA256 must match the manifest"),
        ("changed-compiler", "Compiler complete bytes/SHA256 mismatch"),
        ("changed-source", "Source crc16 complete bytes/SHA256 mismatch"),
        ("existing-output", "Output directory must be fresh"),
        ("dangling-output-symlink", "Output directory must be fresh"),
        ("duplicate-selection", "Select at most nine distinct components"),
        ("source-symlink", "Source path contains a symlink"),
    ]
    for name, expected in cases:
        case = OUT / ("prelaunch-" + name)
        repo, manifest = clone_inputs(case, manifest_raw, source_bytes)
        output = case / "output"
        compiler, sha256, components = COMPILER, SHA256, "crc16,lcm"
        if name == "wrong-explicit-sha":
            sha256 = "0" * 64
        elif name == "changed-compiler":
            compiler = case / "changed-compiler"
            changed = bytes([compiler_raw[0] ^ 1]) + compiler_raw[1:]
            write_new(compiler, changed)
        elif name == "changed-source":
            source = repo / "src/linux_crc16.hepta.in"
            original = source.read_bytes()
            source.write_bytes(bytes([original[0] ^ 1]) + original[1:])
        elif name == "existing-output":
            output.mkdir(mode=0o700)
            write_new(output / "untouched", b"prior output must remain unchanged\n")
        elif name == "dangling-output-symlink":
            output.symlink_to(case / "missing-output-target", target_is_directory=True)
        elif name == "duplicate-selection":
            components = "crc16,crc16"
        elif name == "source-symlink":
            source = repo / "src/linux_crc16.hepta.in"
            source.unlink()
            source.symlink_to(REPO / "src/linux_crc16.hepta.in")
        baseline = snapshot(case)
        attempted = []
        def forbidden(*args, **kwargs):
            attempted.append(True)
            raise AssertionError("No Popen is permitted in a prelaunch fixture")
        module.REPO = repo
        module.subprocess = SimpleNamespace(Popen=forbidden, PIPE=process_types.PIPE)
        stdout, stderr = io.StringIO(), io.StringIO()
        error = None
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                module.main(arguments(manifest, output, compiler, sha256, components))
        except ValueError as exc:
            error = str(exc)
        need(error is not None and expected in error, "Wrong prelaunch rejection: " + name)
        need(not attempted and snapshot(case) == baseline, "Prelaunch wrote inputs or attempted a child")
        if name == "dangling-output-symlink":
            need(not (case / "missing-output-target").exists(), "Dangling target was created")
        report["prelaunch"].append({"name": name, "result": "EXPECTED_REJECTION",
            "exception_type": "ValueError", "error": error, "stdout": stdout.getvalue(),
            "stderr": stderr.getvalue(), "Popen_attempts": 0, "all_case_files_unchanged": True})
        save_report(report)


def recorded_failure_cases(module, manifest_raw, source_bytes, report):
    for kind in ("exit-17", "nonempty-stderr", "timeout", "different-outputs"):
        case = OUT / ("simulated-" + kind)
        repo, manifest = clone_inputs(case, manifest_raw, source_bytes)
        output = case / "output"
        instances = []
        expected_source = source_bytes["src/linux_crc16.hepta.in"]
        class FakeProcess:
            def __init__(self, argv, *, cwd, env, stdin, stdout, stderr, close_fds, preexec_fn):
                need(argv == [str(output / "compiler")] and Path(cwd) == output / "crc16",
                     "Unexpected simulated compiler or cwd")
                need(env == {"PATH": "", "LC_ALL": "C"} and stdin == process_types.PIPE
                     and close_fds is True and preexec_fn is module.limits, "Changed launch contract")
                self.pid = 0  # Test-double sentinel; never an operating-system process identifier.
                self.returncode = None
                self.kills = 0
                self.waits = 0
                self.out, self.err = stdout, stderr
                self.number = len(instances) + 1
                self.argv = argv
                instances.append(self)
            def communicate(self, source, timeout):
                need(source == expected_source and timeout == 120, "Changed exact stdin or timeout")
                if kind == "exit-17":
                    self.out.write(b"simulated original stdout\n")
                    self.returncode = 17
                elif kind == "nonempty-stderr":
                    self.out.write(b"simulated zero-exit stdout\n")
                    self.err.write(b"simulated original stderr\n")
                    self.returncode = 0
                elif kind == "timeout":
                    self.out.write(b"simulated partial timeout stdout\n")
                    raise process_types.TimeoutExpired(self.argv, timeout)
                else:
                    self.out.write(b"first output\n" if self.number == 1 else b"second output\n")
                    self.returncode = 0
                return None, None
            def poll(self):
                return self.returncode
            def kill(self):
                self.kills += 1
            def wait(self):
                self.waits += 1
                self.returncode = -9
                return self.returncode
        module.REPO = repo
        module.subprocess = SimpleNamespace(Popen=FakeProcess, PIPE=process_types.PIPE)
        stdout, stderr = io.StringIO(), io.StringIO()
        error = None
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                module.main(arguments(manifest, output))
        except (ValueError, process_types.TimeoutExpired) as exc:
            error = {"type": type(exc).__name__, "message": str(exc)}
        need(error is not None, "Simulated failure accepted: " + kind)
        raw_report = (output / "report.json").read_bytes()
        observed = json.loads(raw_report)
        count = 2 if kind == "different-outputs" else 1
        need(len(instances) == count and observed["compiler_attempts"] == count
             and observed["compiler_calls"] == count, "Unexpected simulated call count")
        need(observed["status"] == "FAIL" and observed["components"][0]["status"] == "FAIL"
             and observed["components"][1]["status"] == "PENDING", "Did not stop at first component")
        need(not any((output / "objects").iterdir()), "Failed fixture published an object")
        rows = observed["commands"]
        need(len(rows) == count and all(row["pid"] == 0 for row in rows), "Simulation sentinel absent")
        for row in rows:
            for stream in ("stdout", "stderr"):
                actual = Path(row[stream + "_path"]).read_bytes()
                need(identity(actual) == row[stream], "Simulated stream receipt differs")
        if kind == "exit-17":
            need(rows[0]["exit_code"] == 17 and rows[0]["stderr"]["bytes"] == 0, "Exit not retained")
        elif kind == "nonempty-stderr":
            need(rows[0]["exit_code"] == 0 and rows[0]["stderr"]["bytes"] > 0, "Stderr not retained")
        elif kind == "timeout":
            need(error["type"] == "TimeoutExpired" and instances[0].kills == 1
                 and instances[0].waits == 1 and rows[0]["exit_code"] == -9,
                 "Timeout did not kill and wait the obtained test double")
        else:
            need("Two complete compiler outputs differ" in error["message"]
                 and rows[0]["stdout"] != rows[1]["stdout"], "Different outputs not retained")
        if kind != "timeout":
            need(all(p.kills == 0 and p.waits == 0 for p in instances), "Unnecessary simulated cleanup")
        report["recorded_failures"].append({"name": kind, "result": "EXPECTED_FAILURE_RECORDED",
            "fixture_only_test_doubles": True, "pid_zero_is_not_a_real_process": True,
            "simulated_Popen_calls": count, "actual_subprocess_calls": 0, "error": error,
            "stdout": stdout.getvalue(), "stderr": stderr.getvalue(),
            "simulated_build_report": {"path": str(output / "report.json"), **identity(raw_report)},
            "simulated_kills": sum(p.kills for p in instances),
            "simulated_waits": sum(p.waits for p in instances)})
        save_report(report)


def main():
    inputs_raw = INPUTS.read_bytes()
    inputs = json.loads(inputs_raw)
    need(inputs["schema"] == "heptakernel.hia-library-build-execution-inputs.v1", "Input schema")
    rows = inputs["files"]
    raw = {row["role"]: read_pin(row) for row in rows}
    need(raw["fixture"] == Path(__file__).read_bytes(), "Fixture identity")
    manifest_raw = raw["component_manifest"]
    manifest = json.loads(manifest_raw)
    need([x["id"] for x in manifest["components"]] ==
         ["bitmap-and", "crc16", "crc32", "lcm", "rational",
          "bitrev", "gcd", "int-sqrt", "sw-hweight"], "Fixed nine components")
    source_bytes = {x["source"]["path"]: raw["source:" + x["id"]] for x in manifest["components"]}
    need(not OUT.exists() and not OUT.is_symlink(), "Fixture output must be fresh")
    OUT.mkdir(mode=0o700)
    report = {"schema": "heptakernel.hia-library-build-in-process-fixtures.v1",
        "status": "STARTED", "inputs": identity(inputs_raw), "prelaunch": [], "recorded_failures": [],
        "selection_boundaries": [],
        "fixture_only_test_doubles": True, "actual_subprocess_calls": 0,
        "actual_HIA_compiler_calls": 0, "GCC_calls": 0, "native_entries": 0, "guest_entries": 0}
    try:
        save_report(report)
        spec = importlib.util.spec_from_file_location("hia_library_builder_fixed_fixture",
                                                      REPO / "tools/build_hia_libraries.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        selection_boundary_cases(module, manifest, report)
        reject_cases(module, manifest_raw, source_bytes, raw["compiler"], report)
        recorded_failure_cases(module, manifest_raw, source_bytes, report)
        need(len(report["prelaunch"]) == 7 and len(report["recorded_failures"]) == 4, "Case count")
        need(len(report["selection_boundaries"]) == 3 and
             sum(x["result"] == "EXPECTED_SELECTION" for x in report["selection_boundaries"]) == 1 and
             sum(x["result"] == "EXPECTED_REJECTION" for x in report["selection_boundaries"]) == 2,
             "Selection boundary case count")
        need(sum(x["simulated_Popen_calls"] for x in report["recorded_failures"]) == 5,
             "Test-double call count")
        for row in rows:
            need(read_pin(row) == raw[row["role"]], "Original input changed")
        need(INPUTS.read_bytes() == inputs_raw, "Original input catalog changed")
        report.update(status="PASS", all_original_inputs_unchanged=True,
                      actual_cases=14, selection_boundary_cases=3, simulated_Popen_calls=5,
                      process_cleanup_evidence="Only in-process test-double branches; no host-process ownership claim.")
    except BaseException as exc:
        report.update(status="FAIL", error=type(exc).__name__ + ": " + str(exc))
        raise
    finally:
        save_report(report)
        print(json.dumps({"status": report["status"], "report": str(OUT / "report.json"),
            "prelaunch_cases": len(report["prelaunch"]), "recorded_failure_cases": len(report["recorded_failures"]),
            "selection_boundary_cases": len(report["selection_boundaries"]),
            "actual_subprocess_calls": 0, "actual_HIA_compiler_calls": 0}, sort_keys=True))


if __name__ == "__main__":
    main()
