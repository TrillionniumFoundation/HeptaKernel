#!/usr/bin/env python3
"""Run frozen time64 source/model checks in a bounded private staging tree."""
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
import traceback

SCHEMA = "heptakernel.linux-time64-values-check-entry.v1"
PINS = {
    "source": {
        "compatibility/hia-link-disjoint-toolchain-lock.json": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
        "compatibility/native-linux-time64-values-v1-abi.json": "5af4dc560826471f6ce2bf00b9af076245ff9c47621a25ae6612e2ad70ee3481",
        "compatibility/native-linux-time64-values-v1-linux-source-lock.json": "3b957539f362146050a252962770af9d6f0f93202742a0079ba5727d6eda590a",
        "docs/native-linux-time64-values-v1.md": "565cfe2ce3fa39c5284baff27f6e2d8abb1bb215066b73de3239f1fd3a5a66e2",
        "src/linux_dirent64_batch.hepta": "6130a8300cb12471f7a41de08829cfde702ccca58af4175c8c43d90b41f2634c",
        "src/linux_time64_values_v1.hepta": "5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1",
        "tests/linux_reference/time64_locked/include/linux/time64.h": "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
        "tests/linux_reference/time64_locked/include/uapi/linux/time_types.h": "45f5bd4a2412fe6c1f1415a1e00e8521ad45f37117ab7dd1e9fafd7f922b224a",
        "tests/linux_reference/time64_locked/include/vdso/time64.h": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
        "tests/linux_reference/time64_locked/kernel/time/time.c": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e",
        "tests/linux_time64_values_v1_cases.py": "49bcf4a58312e9dd471dcdeafb1b749a520615b144875cf768d25dd277dc5820",
        "tests/linux_time64_values_v1_reference.py": "73e0f8fbdf9f68e22bcf7d5621d4efa2f7f5b4fbfee97fad766039849694e5ef",
        "tests/test_author_linux_time64_values_v1.py": "622dc52b3257d618d768bee3bbe0e34a4dca71989c624da9eaddfb67289011ab",
        "tools/author_linux_time64_values_v1.py": "1c835ba715aabf0760a3419675057cda46aac37174973a32770614cdffc83e92"
    },
    "models": {
        "tests/linux_time64_values_v1_reference.py": "73e0f8fbdf9f68e22bcf7d5621d4efa2f7f5b4fbfee97fad766039849694e5ef",
        "tests/linux_time64_values_v1_cases.py": "49bcf4a58312e9dd471dcdeafb1b749a520615b144875cf768d25dd277dc5820",
        "tests/test_linux_time64_values_v1_models.py": "59b6338c1dfe688680bda1d71c80eff60549d05f262565ce286ebacd5b1421f9"
    }
}
SCRIPTS = {"source": "tests/test_author_linux_time64_values_v1.py",
           "models": "tests/test_linux_time64_values_v1_models.py"}
EXPECTED_TESTS = {"source": 7, "models": 10}
EXPECTED_VECTORS = 2218


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read_regular(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or path.is_symlink():
        raise ValueError("not a singly linked regular input: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode)
    if fields(before) != fields(after) or len(raw) != before.st_size:
        raise ValueError("input changed during complete read: " + str(path))
    return raw, {**identity(raw), "mode": stat.S_IMODE(before.st_mode)}


def write_new(path, raw, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)
    if path.read_bytes() != raw or stat.S_IMODE(path.stat().st_mode) != mode:
        raise ValueError("output byte/mode readback failed: " + str(path))


def write_json(path, value):
    write_new(path, (json.dumps(value, sort_keys=True, indent=2) + "\n").encode())


def prepare(root, stage, pins, records):
    """Copy only explicit files; never enumerate the source checkout."""
    stage.mkdir(mode=0o700)
    for relative, expected_sha in sorted(pins.items()):
        original = root / relative
        if original.resolve(strict=True) != original:
            raise ValueError("symbolic link in selected input path: " + str(original))
        raw, before = read_regular(original)
        if before["sha256"] != expected_sha:
            raise ValueError("pinned input differs: " + relative)
        target = stage / relative
        write_new(target, raw, before["mode"])
        again, after = read_regular(original)
        copied, copy_identity = read_regular(target)
        if again != raw or copied != raw or after != before or copy_identity != before:
            raise ValueError("source/stage changed while copying: " + relative)
        records[relative] = {"original_path": str(original), "stage_path": str(target), **before}


def verify_inputs(stage, records):
    if not stat.S_ISDIR(stage.lstat().st_mode):
        raise ValueError("stage root must remain a real directory")
    seen = set()
    for path in stage.rglob("*"):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("unsupported stage entry: " + str(path))
        seen.add(path.relative_to(stage).as_posix())
    if seen != set(records):
        raise ValueError("stage file inventory changed")
    for relative, before in records.items():
        expected = {key: before[key] for key in ("bytes", "sha256", "mode")}
        original, original_id = read_regular(Path(before["original_path"]))
        copied, copied_id = read_regular(Path(before["stage_path"]))
        if original_id != expected or copied_id != expected or original != copied:
            raise ValueError("final complete input reread differs: " + relative)


def terminate_owned_group(process):
    """Only the new session created by this invocation may be terminated."""
    actions = []
    if process.poll() is not None:
        return actions
    for sig, seconds in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
        try:
            os.killpg(process.pid, sig)
            actions.append(signal.Signals(sig).name)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=seconds)
            break
        except subprocess.TimeoutExpired:
            continue
    if process.poll() is None:
        raise RuntimeError("owned source-check process did not terminate")
    return actions


def validate_child(mode, output, stdout):
    lines = [line for line in stdout.decode("utf-8").splitlines() if line]
    if len(lines) != 1:
        raise ValueError("expected exactly one original JSON summary on stdout")
    summary = json.loads(lines[0])
    if summary.get("status") != "PASS" or summary.get("vectors") != EXPECTED_VECTORS:
        raise ValueError("original checker did not pass the complete vector corpus")
    key = "tests" if mode == "source" else "tests_run"
    if summary.get(key) != EXPECTED_TESTS[mode]:
        raise ValueError("original checker test count differs")
    detail = None
    if mode == "source":
        raw, receipt = read_regular(output / "result" / "report.json")
        detail = json.loads(raw)
        if detail.get("status") != "PASS" or detail.get("failures") or detail.get("errors"):
            raise ValueError("source interpreter detailed report failed")
        if detail["tests"] != 7 or detail["corpus"]["vectors"] != EXPECTED_VECTORS:
            raise ValueError("source interpreter detailed counts differ")
        if len(detail["ir_counterexamples"]) != 9 or summary.get("negative_source_controls") != 9:
            raise ValueError("source counterexample count differs")
        if detail["physical_source_files"] != 14 or len(detail["source_inputs"]) != 14:
            raise ValueError("source interpreter saw an unexpected staging inventory")
        if not detail["source_bytes_modes_before_after_equal"]:
            raise ValueError("source interpreter observed a changed input")
        for name in ("hia_compilers", "decoders", "gates", "library_loads",
                     "native_subject_calls", "privileged_operations", "guests"):
            if detail["execution"][name] != 0:
                raise ValueError("unexpected source-check execution: " + name)
        if detail["execution"]["forbidden_execution_audit_events"]:
            raise ValueError("source-check execution audit refused an operation")
        detail = {"path": str(output / "result" / "report.json"), **receipt}
    return summary, detail


def run(args):
    root = args.root.absolute()
    if root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError("root must be a real checkout directory without symlinks")
    if not args.output.is_absolute():
        raise ValueError("output must be an absolute fresh path")
    output = args.output.absolute()
    if output.exists() or output.is_symlink():
        raise ValueError("output must be new; existing evidence is never overwritten")
    if output.resolve(strict=False) != output or output == root or root in output.parents or output in root.parents:
        raise ValueError("output must be outside the checkout and its ancestors")
    output.mkdir(parents=True, mode=0o700)
    output.chmod(0o700)
    stage, temporary = output / "stage", output / "tmp"
    temporary.mkdir(mode=0o700)
    report = {
        "schema": SCHEMA, "mode": args.mode, "status": "FAIL",
        "root": str(root), "output": str(output), "stage": str(stage),
        "input_files": {}, "errors": [], "child_started": False,
        "returncode": None, "timed_out": False, "termination_signals": [],
        "input_bytes_modes_final_reread_equal": False,
        "scope": "One original isolated Python source/model command; no native compiler or object execution",
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }
    process = None
    entry = Path(__file__).absolute()
    python = Path(sys.executable).resolve(strict=True)
    entry_before = python_before = None
    started = time.monotonic_ns()
    try:
        _, entry_before = read_regular(entry)
        _, python_before = read_regular(python)
        report["entrypoint"] = {"path": str(entry), **entry_before}
        report["python"] = {"path": str(python), "version": sys.version, **python_before}
        prepare(root, stage, PINS[args.mode], report["input_files"])
        report["selected_input_count"] = len(report["input_files"])
        write_json(output / "input-manifest.json", report["input_files"])
        command = [str(python), "-I", "-S", "-B", str(stage / SCRIPTS[args.mode])]
        if args.mode == "source":
            command += ["--output", str(output / "result")]
        environment = {"PATH": "", "TMPDIR": str(temporary), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
        report["command"] = {
            "argv": command, "cwd": str(stage), "env": environment,
            "stdin": "DEVNULL", "timeout_seconds": args.timeout_seconds,
            "start_new_session": True,
            "stdout": str(output / "stdout.bin"), "stderr": str(output / "stderr.bin"),
        }
        write_json(output / "command.json", report["command"])
        with (output / "stdout.bin").open("xb") as stdout, (output / "stderr.bin").open("xb") as stderr:
            process = subprocess.Popen(command, cwd=stage, env=environment,
                                       stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                       start_new_session=True)
            report["child_started"] = True
            report["pid"] = process.pid
            try:
                report["returncode"] = process.wait(timeout=args.timeout_seconds)
            except subprocess.TimeoutExpired:
                report["timed_out"] = True
                report["termination_signals"] = terminate_owned_group(process)
                report["returncode"] = process.returncode
                raise RuntimeError("original Python check timed out; not a passing result")
        if report["returncode"] != 0:
            raise RuntimeError("original Python check failed with return code " + str(report["returncode"]))
        stdout_raw, _ = read_regular(output / "stdout.bin")
        summary, detail = validate_child(args.mode, output, stdout_raw)
        report["original_summary"] = summary
        report["original_detailed_report"] = detail
    except BaseException:
        report["errors"].append(traceback.format_exc())
        if process is not None and process.poll() is None:
            try:
                report["termination_signals"] += terminate_owned_group(process)
                report["returncode"] = process.returncode
            except BaseException:
                report["errors"].append(traceback.format_exc())
    finally:
        report["elapsed_nanoseconds"] = time.monotonic_ns() - started
        for name in ("stdout", "stderr"):
            path = output / (name + ".bin")
            if path.exists():
                try:
                    _, receipt = read_regular(path)
                    report[name] = {"path": str(path), **receipt}
                except BaseException:
                    report["errors"].append(traceback.format_exc())
        try:
            if stage.exists():
                verify_inputs(stage, report["input_files"])
            if len(report["input_files"]) != len(PINS[args.mode]):
                raise ValueError("input preparation did not complete")
            if read_regular(entry)[1] != entry_before or read_regular(python)[1] != python_before:
                raise ValueError("entrypoint or Python executable changed")
            report["input_bytes_modes_final_reread_equal"] = True
        except BaseException:
            report["errors"].append(traceback.format_exc())
        if not report["errors"] and not report["timed_out"] and report["returncode"] == 0:
            report["status"] = "PASS"
        write_json(output / "report.json", report)
    print(json.dumps({"status": report["status"], "mode": args.mode,
                      "input_files": len(report["input_files"]),
                      "returncode": report["returncode"], "timed_out": report["timed_out"],
                      "report": str(output / "report.json")}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--mode", choices=("source", "models"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=300)
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        parser.error("invoke with Python -I -S -B")
    if not 1 <= args.timeout_seconds <= 3600:
        parser.error("timeout must be in [1,3600] seconds")
    raise SystemExit(run(args))


if __name__ == "__main__":
    main()
