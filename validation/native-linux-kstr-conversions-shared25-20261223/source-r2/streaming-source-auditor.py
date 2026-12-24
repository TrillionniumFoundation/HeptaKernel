"""Reviewed shared25 signed64/two-export32 controls; all original suites and machine campaigns stay separate."""
from __future__ import annotations
import argparse
import builtins
import contextlib
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import time
import traceback

ALLOWED_PROJECT_PYTHON = {
    "tests/test_linux_time64_native_static.py", "tests/linux_time64_native_static.py",
    "tools/hia_ordinary_elf.py", "tests/linux_ktime_order_static_contract.py",
    "tests/linux_ktime_order_native_cases.py", "tests/linux_ktime_order_v1_cases.py",
    "tests/linux_ktime_order_v1_reference.py", "tests/linux_ktime_set_native_cases.py",
    "tests/linux_ktime_set_v1_cases.py", "tests/linux_ktime_set_v1_reference.py",
    "tests/linux_ktime_add_safe_v1_cases.py", "tests/linux_ktime_add_safe_v1_reference.py",
    "tests/linux_ktime_delta_native_cases.py", "tests/linux_ktime_delta_v1_cases.py",
    "tests/linux_ktime_delta_v1_reference.py",
    "tests/linux_clocksource_delta_native_cases.py",
    "tests/linux_clocksource_delta_v1_cases.py", "tests/linux_clocksource_delta_v1_reference.py",
    "tests/linux_clocksource_cyc2ns_native_cases.py", "tests/linux_clocksource_cyc2ns_v1_cases.py",
    "tests/linux_clocksource_cyc2ns_v1_reference.py", "tests/test_linux_clocksource_cyc2ns_native_cases.py",
    "tests/linux_clock_mult_shift_native_cases.py", "tests/linux_clock_mult_shift_v1_cases.py",
    "tests/linux_clock_mult_shift_v1_reference.py", "tests/test_linux_clock_mult_shift_native_cases.py",
    "tests/linux_clocksource_limits_native_cases.py", "tests/linux_clocksource_limits_v1_cases.py",
    "tests/linux_clocksource_limits_v1_reference.py",
    "tests/linux_clockevent_delta2ns_native_cases.py",
    "tests/linux_clockevent_delta2ns_v1_cases.py",
    "tests/linux_clockevent_delta2ns_v1_reference.py",
    "tests/linux_nsecs_to_jiffies_hz_native_cases.py",
    "tests/linux_nsecs_to_jiffies_hz_v1_cases.py",
    "tests/linux_nsecs_to_jiffies_hz_v1_reference.py",
    "tests/linux_jiffies64_to_units_hz_native_cases.py",
    "tests/linux_jiffies64_to_units_hz_v1_cases.py",
    "tests/linux_jiffies64_to_units_hz_v1_reference.py",
    "tests/linux_jiffies_to_units_hz_native_cases.py",
    "tests/linux_jiffies_to_units_hz_v1_cases.py",
    "tests/linux_jiffies_to_units_hz_v1_reference.py",
    "tests/linux_units_to_jiffies_hz_native_cases.py",
    "tests/linux_units_to_jiffies_hz_v1_cases.py",
    "tests/linux_units_to_jiffies_hz_v1_reference.py",
    "tests/linux_jiffies_clock_hz_native_cases.py",
    "tests/linux_jiffies_clock_hz_v1_cases.py",
    "tests/linux_jiffies_clock_hz_v1_reference.py",
    "tests/linux_kstrtoull_native_cases.py",
    "tests/linux_kstrtoull_v1_cases.py",
    "tests/linux_kstrtoull_v1_reference.py",
    "tests/linux_kstrtoll_native_cases.py", "tests/linux_kstrtoll_v1_cases.py",
    "tests/linux_kstrtoll_v1_reference.py", "tests/linux_kstrto32_native_cases.py",
    "tests/linux_kstrto32_v1_cases.py", "tests/linux_kstrto32_v1_reference.py",
}
EXPECTED_TESTS = 256
EXPECTED_INPUT_COUNT = 461


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def write_json(path, value):
    path.write_bytes((json.dumps(value, sort_keys=True, indent=2) + "\n").encode())
    path.chmod(0o644)


def within(path, root):
    try:
        return path.relative_to(root)
    except ValueError:
        return None


def inventory(root, expected, snapshot=None):
    found = []
    for directory, dirs, names in os.walk(root, followlinks=False):
        assert all(not (Path(directory) / name).is_symlink() for name in dirs)
        for name in names:
            path = Path(directory) / name
            assert path.is_file() and not path.is_symlink()
            found.append(path.relative_to(root).as_posix())
    assert sorted(found) == sorted(expected)
    rows = {}
    for name, pin in sorted(expected.items()):
        path = root / name
        raw = path.read_bytes()
        mode = stat.S_IMODE(path.stat().st_mode)
        row = {**identity(raw), "mode": mode}
        assert row == pin, (name, row, pin)
        if snapshot is not None:
            target = snapshot / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(mode)
            assert target.read_bytes() == path.read_bytes() == raw
            assert stat.S_IMODE(target.stat().st_mode) == mode
        rows[name] = row
    return rows


def streamed_jsonl_identity(path):
    """Read complete immutable JSONL bytes in chunks; retain original bytes elsewhere."""
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink()
    sha256 = hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
    size = lines = 0
    last = b""
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            sha256.update(chunk)
            git.update(chunk)
            size += len(chunk)
            lines += chunk.count(b"\n")
            last = chunk[-1:]
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before,key) == getattr(after,key) for key in fields)
    assert size == before.st_size and last == b"\n"
    return {"bytes":size,"sha256":sha256.hexdigest(),"git_blob":git.hexdigest()},lines


def streamed_regular_identity(path, *, count_splitlines=False):
    """Hash every byte; optionally count exact bytes.splitlines() boundaries."""
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and not path.is_symlink()
    sha256 = hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
    size = lines = 0
    last = b""
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            sha256.update(chunk)
            git.update(chunk)
            size += len(chunk)
            if count_splitlines:
                lines += chunk.count(b"\r") + chunk.count(b"\n") - chunk.count(b"\r\n")
                if last == b"\r" and chunk[:1] == b"\n":
                    lines -= 1
            last = chunk[-1:]
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, key) == getattr(after, key) for key in fields)
    assert size == before.st_size
    actual = {"bytes": size, "sha256": sha256.hexdigest(), "git_blob": git.hexdigest()}
    if count_splitlines:
        if size and last not in (b"\r", b"\n"):
            lines += 1
        return actual, lines
    return actual


def main():
    parser = argparse.ArgumentParser()
    for option in ("root", "output", "inputs", "inputs-sha256", "driver-sha256"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert not sys.flags.optimize and __debug__
    root, output, manifest = map(Path, (args.root, args.output, args.inputs))
    assert root.is_absolute() and root.resolve() == root and root.is_dir()
    assert output.is_absolute() and output.parent.resolve() == output.parent and not output.exists()
    assert within(output, root) is None and within(root, output) is None
    assert manifest.is_absolute() and manifest.resolve() == manifest
    driver_raw, manifest_raw = Path(__file__).read_bytes(), manifest.read_bytes()
    assert identity(driver_raw)["sha256"] == args.driver_sha256
    assert identity(manifest_raw)["sha256"] == args.inputs_sha256
    document = json.loads(manifest_raw)
    expected = document["source_inputs"]
    assert document["root"] == str(root) and len(expected) == EXPECTED_INPUT_COUNT
    assert document["qualification"]["source_controls_executed"] is False
    assert ALLOWED_PROJECT_PYTHON <= set(expected)
    output.mkdir(mode=0o700)
    (output / "exact-input-manifest.json").write_bytes(manifest_raw)
    (output / "executed-driver.py").write_bytes(driver_raw)
    report = {
        "schema": "heptakernel.kstr-conversions-shared25-source-audit.v1",
        "status": "RUNNING", "root": str(root), "output": str(output),
        "argv": list(sys.argv), "driver": identity(driver_raw),
        "inputs_manifest": identity(manifest_raw),
        "python": {"executable": sys.executable, "version": sys.version,
                   "isolated": sys.flags.isolated, "no_site": sys.flags.no_site,
                   "dont_write_bytecode": sys.dont_write_bytecode},
        "tests": {"planned": EXPECTED_TESTS, "retained_complete_methods": 200,
                  "retained_explicit_parent_restoration_methods": 4,
                  "retained_exact_abi_identity_methods": 0,
                  "retained_cyc2ns_adapter_methods": 14,
                  "retained_mult_shift_adapter_methods": 14,
                  "new_actual_candidate_methods": 24, "new_adapter_methods": 0, "ran": 0},
        "new_execution": {"C_compiler": 0, "HIA_compiler": 0, "decoder": 0,
                          "gate": 0, "native_load": 0, "native_call": 0,
                          "guest": 0, "privileged": 0},
        "original_leaf_hia_source14_reexecuted": False,
        "original_mult_shift_hia_source24_reexecuted": False,
        "new_adapter_model_methods_planned": 0,
        "original_limits_hia_source26_reexecuted": False,
        "independent_limits_adapter14_reexecuted": False,
        "original_clockevent_source19_reexecuted": False,
        "independent_clockevent_adapter16_reexecuted": False,
        "original_nsecs_source21_reexecuted": False,
        "independent_nsecs_adapter16_reexecuted": False,
        "original_units_source24_reexecuted": False,
        "independent_units_adapter16_reexecuted": False,
        "original_word_source26_reexecuted": False,
        "independent_word_adapter16_reexecuted": False,
        "original_forward_source26_reexecuted": False,
        "independent_forward_adapter16_reexecuted": False,
        "published_ssa_units26_word28_reexecuted": False,
        "original_clock_hz_source26_reexecuted": False,
        "independent_clock_hz_adapter16_reexecuted": False,
        "original_kstrtoull_source14_reexecuted": False,
        "independent_kstrtoull_adapter16_reexecuted": False,
        "actual_kstrtoull_launcher14_executed": False,
        "historical_kstrtoull_native_calls_are_new_execution": False,
        "project_read_scope": "Source snapshots plus complete shared controls, named pure functions and independent adapter/models; not a functional-only import closure",
        "full_native_build_closure_measured": False,
        "started_monotonic": time.monotonic(),
    }
    forbidden_modules = {"ctypes", "cffi", "multiprocessing", "socket", "linux_time64_native"}
    blocked, project_reads, active = [], set(), {"on": False}
    original_import = builtins.__import__

    def deny(kind, detail):
        row = {"kind": kind, "detail": repr(detail)}
        blocked.append(row)
        raise RuntimeError(("pure source execution barrier", row))

    def guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
        if active["on"] and name.split(".")[0] in forbidden_modules:
            deny("forbidden module", name)
        return original_import(name, globals, locals, fromlist, level)

    def audit(event, arguments):
        if not active["on"]:
            return
        if event.startswith(("subprocess.", "ctypes.", "socket.")) or event in {
            "os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp",
            "os.exec", "os.spawn", "os.spawnv", "os.spawnve", "pty.spawn"}:
            deny(event, arguments)
        if event == "import" and arguments and str(arguments[0]).split(".")[0] in forbidden_modules:
            deny("forbidden import", arguments[0])
        if event == "exec" and arguments:
            filename = arguments[0].co_filename
            if filename.endswith(".py.txt"):
                deny("ancestor data execution", filename)
            path = Path(filename)
            relative = within(path, root) if path.is_absolute() else None
            if relative is not None and relative.as_posix() not in ALLOWED_PROJECT_PYTHON:
                deny("project execution outside whitelist", filename)
        if event == "open" and arguments and isinstance(arguments[0], (str, bytes, os.PathLike)):
            path = Path(os.fsdecode(arguments[0]))
            if not path.is_absolute():
                path = Path.cwd() / path
            path = Path(os.path.abspath(path))
            mode = arguments[1] if len(arguments) > 1 else ""
            flags = arguments[2] if len(arguments) > 2 and type(arguments[2]) is int else 0
            writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            writing = writing or (isinstance(mode, str) and any(char in mode for char in "wax+"))
            if writing and within(path, output) is None:
                deny("write outside evidence", str(path))
            relative = within(path, root)
            if relative is not None and path.is_file():
                name = relative.as_posix()
                if writing or name not in expected:
                    deny("project read/write outside declared inventory", name)
                project_reads.add(name)
        if event == "os.chdir":
            deny("cwd change in pure controls", arguments)
        if event in {"os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.chmod",
                     "os.truncate", "os.link", "os.symlink"}:
            if event == "os.symlink":
                targets = [(arguments[1], arguments[2] if len(arguments) > 2 else None)]
            elif event in {"os.rename", "os.link"}:
                targets = [(arguments[index], arguments[index + 2] if len(arguments) > index + 2 else None)
                           for index in (0, 1)]
            else:
                fd_index = 2 if event in {"os.mkdir", "os.chmod"} else 1
                targets = [(arguments[0], arguments[fd_index] if len(arguments) > fd_index else None)]
            for item, dir_fd in targets:
                if isinstance(item, (str, bytes, os.PathLike)):
                    path = Path(os.fsdecode(item))
                    if not path.is_absolute():
                        if type(dir_fd) is int and dir_fd >= 0:
                            directory = Path(os.readlink("/proc/self/fd/" + str(dir_fd)))
                            assert directory.is_absolute()
                        else:
                            directory = Path.cwd()
                        path = directory / path
                    if within(Path(os.path.abspath(path)), output) is None:
                        deny("mutation outside evidence", (event, str(path)))

    previous_pycache_prefix = sys.pycache_prefix
    sys.pycache_prefix = str(output / "unused-bytecode")
    report["bytecode_cache"] = {"previous_prefix": previous_pycache_prefix,
                                "active_prefix": sys.pycache_prefix,
                                "writes_disabled": sys.dont_write_bytecode}
    write_json(output / "report.json", report)
    before = {}
    stdout_path, stderr_path = output / "controls.stdout", output / "controls.stderr"
    try:
        before = inventory(root, expected, output / "inputs")
        report["source_inputs_before"] = before
        assert not forbidden_modules.intersection(sys.modules)
        sys.addaudithook(audit)
        builtins.__import__ = guarded_import
        active["on"] = True
        entry = root / "tests/test_linux_time64_native_static.py"
        sys.argv = [str(entry), "--output", str(output / "controls")]
        code = None
        with stdout_path.open("w", encoding="utf-8") as stdout, stderr_path.open("w", encoding="utf-8") as stderr:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                try:
                    runpy.run_path(str(entry), run_name="__main__")
                except SystemExit as stopped:
                    code = stopped.code
        report["source_entry_exit"] = code
        child_path = output / "controls/report.json"
        assert child_path.is_file(), "a missing source report never means PASS"
        child_raw = child_path.read_bytes()
        child = json.loads(child_raw)
        report["source_report"] = {"identity": identity(child_raw), "path": str(child_path)}
        report["tests"].update(ran=child["tests"], failures=child["failures"], errors=child["errors"])
        assert code == 0 and child["status"] == "PASS"
        assert child["tests"] == EXPECTED_TESTS and child["failures"] == child["errors"] == 0
        assert child["retained_order_whole_control_methods"] == 44
        assert child["order_make_control_methods_extended"] == 1
        assert child["retained_three_leaf_whole_control_methods"] == 11
        assert child["new_clocksource_integration_controls"] == 10
        assert child["source_launcher_original_suites_reexecuted"] is False
        assert child["current_native_git"] == "d27f800650dd034e4e6888026b83e18863344709"
        assert child["retained_clocksource_control_methods_whole"] == 66
        assert child["new_cyc2ns_integration_controls"] == 12
        assert child["new_cyc2ns_adapter_model_controls"] == 14
        assert child["cyc2ns_original_source14_reexecuted"] is False
        assert child["cyc2ns_actual_native_calls"] == 0
        assert child["cyc2ns_corpus_vectors"] == 4964
        synthetic = child["cyc2ns_synthetic_observer"]
        assert synthetic["rows"] == 39712 and synthetic["complete_synthetic_root_span_bytes"] == 3004784
        assert (synthetic["successes"], synthetic["refusals"]) == (38000, 1712)
        synthetic_path = Path(synthetic["path"])
        assert within(synthetic_path, output) is not None
        cyc_identity, cyc_lines = streamed_regular_identity(synthetic_path, count_splitlines=True)
        assert cyc_identity == {key: synthetic[key] for key in ("bytes", "sha256", "git_blob")}
        assert cyc_lines == 39712
        adapter_evidence = child["cyc2ns_adapter_evidence"]
        adapter_path = Path(adapter_evidence["path"])
        assert within(adapter_path, output) is not None
        adapter_raw = adapter_path.read_bytes()
        assert identity(adapter_raw) == {key: adapter_evidence[key] for key in ("bytes", "sha256", "git_blob")}
        assert len(json.loads(adapter_raw)["vectors"]) == 4964
        del adapter_raw
        report["synthetic_observer"] = synthetic
        report["independent_adapter_evidence"] = adapter_evidence
        assert child["retained_prior_shared_methods"] == 186
        assert child["retained_prior_shared_methods_whole"] == 182
        assert child["prior_shared_methods_extended_by_explicit_parent_restoration"] == 4
        assert child["prior_shared_methods_updated_exact_abi_identity"] == 0
        assert child["prior_shared_methods_extended_by_exact_inverse_or_abi_identity"] == 4
        assert child["retained_prior_cyc2ns_adapter_controls_whole"] == 14
        assert child["prior_cyc2ns_adapter_controls_reexecuted"] == 14
        assert child["new_mult_shift_integration_controls"] == 12
        assert child["new_mult_shift_adapter_controls"] == 14
        assert child["mult_shift_original_source24_reexecuted"] is False
        assert child["mult_shift_actual_native_calls"] == 0
        assert child["mult_shift_corpus_vectors"] == 2178
        mult_synthetic = child["mult_shift_synthetic_observer"]
        assert mult_synthetic["rows"] == 17424
        assert mult_synthetic["complete_synthetic_root_span_bytes"] == 1319208
        assert (mult_synthetic["successes"], mult_synthetic["refusals"]) == (16200, 1224)
        mult_synthetic_path = Path(mult_synthetic["path"])
        assert within(mult_synthetic_path, output) is not None
        mult_identity, mult_lines = streamed_regular_identity(mult_synthetic_path, count_splitlines=True)
        assert mult_identity == {key: mult_synthetic[key] for key in ("bytes", "sha256", "git_blob")}
        assert mult_lines == 17424
        mult_adapter_evidence = child["mult_shift_adapter_evidence"]
        mult_adapter_path = Path(mult_adapter_evidence["path"])
        assert within(mult_adapter_path, output) is not None
        mult_adapter_raw = mult_adapter_path.read_bytes()
        assert identity(mult_adapter_raw) == {key: mult_adapter_evidence[key] for key in ("bytes", "sha256", "git_blob")}
        assert len(json.loads(mult_adapter_raw)["vectors"]) == 2178
        del mult_adapter_raw
        report["mult_shift_synthetic_observer"] = mult_synthetic
        report["mult_shift_independent_adapter_evidence"] = mult_adapter_evidence
        assert child["retained_adapter_methods"] == 28
        assert child["new_limits_integration_controls"] == 12
        assert child["limits_original_source26_reexecuted"] is False
        assert child["limits_independent_adapter14_reexecuted"] is False
        assert child["limits_independent_adapter14_report"] == "c50808a1593b0404fe136fdd30e1251a0584a2e8"
        assert child["limits_independent_adapter14_original_records"] == "6a7d4362e8e787507feded809bf15a680632b935"
        assert child["limits_actual_native_calls"] == 0 and child["limits_corpus_vectors"] == 4910
        assert child["limits_native_plan_calls"] == 39280
        assert child["limits_native_plan_journal_events"] == 78560
        assert child["limits_native_plan_alignments"] == list(range(8))
        assert child["limits_native_plan_mutable_view_calls"] == 37344
        assert child["limits_native_plan_scalar_repetitions_without_alignment_credit"] == 1936
        assert child["limits_native_plan_complete_root_span_bytes"] == 3119216
        limits_synthetic = child["limits_synthetic_observer"]
        assert limits_synthetic["rows"] == 39280
        assert limits_synthetic["complete_synthetic_root_span_bytes"] == 3119216
        assert limits_synthetic["scalar_repetitions_without_alignment_credit"] == 1936
        assert limits_synthetic["mutable_view_observations"] == 37344
        assert limits_synthetic["view_successes"] + limits_synthetic["view_refusals"] == 37344
        assert limits_synthetic["per_entry"] == {
            "native_linux_clocksource_max_adjustment_v1": 264,
            "native_linux_clocksource_max_raw_delta_v1": 1672,
            "native_linux_clocks_max_nsecs_v1": 37344,
        }
        limits_path = Path(limits_synthetic["path"])
        assert within(limits_path, output) is not None
        limits_identity, limits_lines = streamed_regular_identity(limits_path, count_splitlines=True)
        assert limits_identity == {key: limits_synthetic[key]
                                        for key in ("bytes", "sha256", "git_blob")}
        assert limits_lines == 39280
        report["limits_synthetic_observer"] = limits_synthetic
        report["limits_source_pin_count"] = len(child["limits_source_pins"])
        assert report["limits_source_pin_count"] == 28
        assert all(expected[name] == pin for name, pin in child["limits_source_pins"].items())
        assert child["new_clockevent_integration_controls"] == 12
        assert child["clockevent_original_source19_reexecuted"] is False
        assert child["clockevent_independent_adapter16_reexecuted"] is False
        assert child["clockevent_independent_adapter16_report"] == "fcc93c6e9c92015ecec66f28f696ee615d242dd8"
        assert child["clockevent_independent_adapter16_original_records"] == "4a913cb1a632689b564f59bb9cc7765dae68c6df"
        assert child["clockevent_actual_native_calls"] == 0 and child["clockevent_corpus_vectors"] == 7278
        assert child["clockevent_native_plan_calls"] == 58224
        assert child["clockevent_native_plan_journal_events"] == 116448
        assert child["clockevent_native_plan_alignments"] == list(range(8))
        assert child["clockevent_native_plan_complete_root_span_bytes"] == 4862216
        clockevent_synthetic = child["clockevent_synthetic_observer"]
        assert clockevent_synthetic["rows"] == 58224
        assert clockevent_synthetic["complete_synthetic_root_span_bytes"] == 4862216
        assert (clockevent_synthetic["successes"], clockevent_synthetic["refusals"]) == (49264, 8960)
        assert clockevent_synthetic["per_entry"] == {
            "native_linux_clockevent_delta2ns_v1": 17904,
            "native_linux_cev_delta2ns_v1": 40320,
        }
        clockevent_path = Path(clockevent_synthetic["path"])
        assert within(clockevent_path, output) is not None
        clockevent_identity, clockevent_lines = streamed_regular_identity(clockevent_path, count_splitlines=True)
        assert clockevent_identity == {key: clockevent_synthetic[key]
                                           for key in ("bytes", "sha256", "git_blob")}
        assert clockevent_lines == 58224
        report["clockevent_synthetic_observer"] = clockevent_synthetic
        report["clockevent_source_pin_count"] = len(child["clockevent_source_pins"])
        assert report["clockevent_source_pin_count"] == 29
        assert all(expected[name] == pin for name, pin in child["clockevent_source_pins"].items())
        assert child["new_nsecs_integration_controls"] == 12
        assert child["nsecs_original_source21_reexecuted"] is False
        assert child["nsecs_independent_adapter16_reexecuted"] is False
        assert child["nsecs_original_source21_report"] == "a64b8a58603cb16334f27d2feae21772c6913be2"
        assert child["nsecs_independent_adapter16_report"] == "50f20601c23ed9903efc76d10f35fbce1d5120d0"
        assert child["nsecs_actual_native_calls"] == 0 and child["nsecs_corpus_vectors"] == 14828
        assert child["nsecs_native_plan_calls"] == 118624
        assert child["nsecs_native_plan_journal_events"] == 237248
        assert child["nsecs_native_plan_alignments"] == list(range(8))
        assert child["nsecs_native_plan_complete_root_span_bytes"] == 8960048
        nsecs_synthetic = child["nsecs_synthetic_observer"]
        assert nsecs_synthetic["rows"] == nsecs_synthetic["mutable_view_observations"] == 118624
        assert nsecs_synthetic["complete_synthetic_root_span_bytes"] == 8960048
        assert (nsecs_synthetic["view_successes"], nsecs_synthetic["view_refusals"]) == (117984, 640)
        assert nsecs_synthetic["per_entry"] == {
            "native_linux_nsecs_to_jiffies64_hz_v1": 108416,
            "native_linux_nsecs_to_jiffies_hz_v1": 10208,
        }
        nsecs_path = Path(nsecs_synthetic["path"])
        assert within(nsecs_path, output) is not None
        nsecs_identity, nsecs_lines = streamed_regular_identity(nsecs_path, count_splitlines=True)
        assert nsecs_identity == {key: nsecs_synthetic[key]
                                       for key in ("bytes", "sha256", "git_blob")}
        assert nsecs_lines == 118624
        report["nsecs_synthetic_observer"] = nsecs_synthetic
        report["nsecs_source_pin_count"] = len(child["nsecs_source_pins"])
        assert report["nsecs_source_pin_count"] == 28
        assert all(expected[name] == pin for name, pin in child["nsecs_source_pins"].items())
        assert child["new_jiffies64_units_integration_controls"] == 15
        assert child["units_original_source24_reexecuted"] is False
        assert child["units_independent_adapter16_reexecuted"] is False
        assert child["units_original_source24_report"] == "4b3b37327e0ba602d5070317e0bc2c51bd021417"
        assert child["units_independent_adapter16_report"] == "48c42b66c2cfbcd271b344f1bc5956e5b2919ed2"
        assert child["units_actual_native_calls"] == 0 and child["units_corpus_vectors"] == 27122
        assert child["units_native_plan_calls"] == 216976
        assert child["units_native_plan_journal_events"] == 433952
        assert child["units_native_plan_alignments"] == list(range(8))
        assert child["units_native_plan_complete_root_span_bytes"] == 16386936
        assert child["shared_native_component_count"] == 25
        assert child["units_ci_matrix_configured"] is True
        assert child["units_ci_job_observed"] is False
        assert child["current_launcher_git"] == "ddd53f467a5b553775fab1bb55299ae6321292e4"
        assert child["units_launcher_source_inputs"] == 28
        assert child["units_launcher_original_lists"] == 7
        assert child["units_launcher_source_tests"] == 26
        units_synthetic = child["units_synthetic_observer"]
        assert units_synthetic["rows"] == units_synthetic["mutable_view_observations"] == 216976
        assert units_synthetic["complete_synthetic_root_span_bytes"] == 16386936
        assert (units_synthetic["view_successes"],units_synthetic["view_refusals"]) == (216176,800)
        assert units_synthetic["per_entry"] == {
            "native_linux_jiffies64_to_nsecs_hz_v1":108512,
            "native_linux_jiffies64_to_msecs_hz_v1":108464,
        }
        units_path = Path(units_synthetic["path"])
        assert within(units_path,output) is not None and units_path.resolve() == units_path
        units_identity,units_lines = streamed_jsonl_identity(units_path)
        assert units_identity == {key:units_synthetic[key] for key in ("bytes","sha256","git_blob")}
        assert units_lines == 216976
        report["units_synthetic_observer"] = units_synthetic
        report["units_source_pin_count"] = len(child["units_source_pins"])
        assert report["units_source_pin_count"] == 33
        assert all(expected[name] == pin for name,pin in child["units_source_pins"].items())
        assert child["new_jiffies_word_units_integration_controls"] == 15
        assert child["word_original_source26_reexecuted"] is False
        assert child["word_independent_adapter16_reexecuted"] is False
        assert child["word_original_source26_commit"] == "f4a25a980225b6d547997b8a94a15721dca0a9e7"
        assert child["word_original_source26_actual_peer"] == "7e9bab2e7dad57c87e6013387893f2d828ea3ce1"
        assert child["word_independent_adapter16_report"] == "dfd260fbc04e33eda44c20575d43da2c952f7ecb"
        assert child["word_independent_adapter16_original_records"] == "d001df7f61773dfa964a7a336062f4ea8a78f2fa"
        assert child["word_prior_control_parent"] == "3a4516c727ac3947d9ae54c7f2a37a573cde4964"
        assert child["word_actual_native_calls"] == 0 and child["word_corpus_vectors"] == 41121
        assert child["word_native_plan_calls"] == 328968
        assert child["word_native_plan_journal_events"] == 657936
        assert child["word_native_plan_alignments"] == list(range(8))
        assert child["word_native_plan_complete_root_span_bytes"] == 25130916
        assert child["word_native_plan_successes"] == 328032
        assert child["word_native_plan_refusals"] == 936
        assert child["word_ci_matrix_configured"] is True
        assert child["word_ci_job_observed"] is False
        assert child["word_launcher_source_inputs"] == 32
        assert child["word_launcher_original_lists"] == 7
        assert child["word_launcher_source_tests"] == 28
        assert child["word_output_bytes"] == 8 and child["word_metadata_bytes"] == 992
        assert child["word_u32_results_before_nsecs_multiply"] is True
        word_synthetic = child["word_synthetic_observer"]
        assert word_synthetic["rows"] == word_synthetic["mutable_view_observations"] == 328968
        assert word_synthetic["complete_synthetic_root_span_bytes"] == 25130916
        assert (word_synthetic["view_successes"],word_synthetic["view_refusals"]) == (328032,936)
        assert word_synthetic["per_entry"] == {
            "native_linux_jiffies_to_msecs_hz_v1":109592,
            "native_linux_jiffies_to_usecs_hz_v1":109688,
            "native_linux_jiffies_to_nsecs_hz_v1":109688,
        }
        word_path = Path(word_synthetic["path"])
        assert within(word_path,output) is not None and word_path.resolve() == word_path
        word_identity,word_lines = streamed_jsonl_identity(word_path)
        assert word_identity == {key:word_synthetic[key] for key in ("bytes","sha256","git_blob")}
        assert stat.S_IMODE(word_path.stat().st_mode) == word_synthetic["mode"]
        assert word_lines == 328968
        report["word_synthetic_observer"] = word_synthetic
        report["word_source_pin_count"] = len(child["word_source_pins"])
        assert report["word_source_pin_count"] == 37
        assert all(expected[name] == pin for name,pin in child["word_source_pins"].items())
        assert child["new_units_to_jiffies_integration_controls"] == 15
        assert child["forward_original_source26_reexecuted"] is False
        assert child["forward_independent_adapter16_reexecuted"] is False
        assert child["forward_original_source26_commit"] == "13a140b7e0fdf224098b2bfb66eae792caafd4e0"
        assert child["forward_original_source26_report"] == "aa09d00ebe0e290c40a3ea0cea24fe976a687448"
        assert child["forward_independent_adapter16_report"] == "d17ba392e1398379f281200a92d9acaa8031409b"
        assert child["forward_independent_adapter16_original_records"] == "f985a39ca4aaa7b33d284b5229fb0e7d4020b15f"
        assert child["forward_prior_control_parent"] == "39c4f2822dec924342dc9a1335fd2d77dc657b72"
        assert child["forward_current_input_count"] == EXPECTED_INPUT_COUNT
        assert child["forward_actual_native_calls"] == 0 and child["forward_corpus_vectors"] == 52473
        assert child["forward_native_plan_calls"] == 419784
        assert child["forward_native_plan_journal_events"] == 839568
        assert child["forward_native_plan_alignments"] == list(range(8))
        assert child["forward_native_plan_complete_root_span_bytes"] == 31889580
        assert child["forward_native_plan_successes"] == 419160
        assert child["forward_native_plan_refusals"] == 624
        assert child["forward_ci_matrix_configured"] is True
        assert child["forward_ci_job_observed"] is False
        assert child["forward_launcher_source_inputs"] == 38
        assert child["forward_launcher_original_lists"] == 8
        assert child["forward_launcher_source_tests"] == 26
        assert child["forward_output_bytes"] == 8 and child["forward_metadata_bytes"] == 672
        assert child["forward_input_low32_is_leaf_semantics_only"] is True
        assert child["forward_fixed_point_and_wide_results_retained"] is True
        forward_synthetic = child["forward_synthetic_observer"]
        assert forward_synthetic["rows"] == forward_synthetic["mutable_view_observations"] == 419784
        assert forward_synthetic["complete_synthetic_root_span_bytes"] == 31889580
        assert (forward_synthetic["view_successes"],forward_synthetic["view_refusals"]) == (419160,624)
        assert forward_synthetic["per_entry"] == {
            "native_linux_msecs_to_jiffies_hz_v1":209800,
            "native_linux_usecs_to_jiffies_hz_v1":209984,
        }
        forward_path = Path(forward_synthetic["path"])
        assert within(forward_path,output) is not None and forward_path.resolve() == forward_path
        forward_identity,forward_lines = streamed_jsonl_identity(forward_path)
        assert forward_identity == {key:forward_synthetic[key] for key in ("bytes","sha256","git_blob")}
        assert stat.S_IMODE(forward_path.stat().st_mode) == forward_synthetic["mode"]
        assert forward_lines == 419784
        report["forward_synthetic_observer"] = forward_synthetic
        report["forward_source_pin_count"] = len(child["forward_source_pins"])
        assert report["forward_source_pin_count"] == 43
        assert all(expected[name] == pin for name,pin in child["forward_source_pins"].items())
        assert child["current_units64_source_methods"] == 26
        assert child["current_word_source_methods"] == 28
        assert child["units64_word_ssa_source_suites_reexecuted"] is False
        assert child["units64_word_ssa_original_reports"] == [
            "ffb914610f1b96fba4ee2ea5e882154bcc6a6b23",
            "946529d8a85a186d35dec0910e38ac6b4ed91313",
        ]
        ssa = child["units64_word_ssa_source_binding"]
        assert ssa["status"] == "COMPLETE_CURRENT_BYTES_AND_INVERSES"
        assert ssa["source_commit"] == "f6babc32ea9e817d4aaa794de80a91e70e83fe25"
        assert ssa["source_suites_reexecuted"] is False and ssa["machine_executions"] == 0
        proof_path = "tests/fixtures/linux_units_to_jiffies_hz_native_integration/units-word-ssa-whole-inverse.json"
        proof = json.loads((root / proof_path).read_bytes())
        proof_rows = {row["path"]:row for row in proof["rows"]}
        assert len(ssa["rows"]) == len(proof_rows) == 10
        assert {row["path"] for row in ssa["rows"]} == set(proof_rows)
        for row in ssa["rows"]:
            original = proof_rows[row["path"]]
            assert row["identity"] == expected[row["path"]] == original["candidate"]
            assert row["parent"] == original["parent"] and row["kind"] == original["kind"]
            assert row["whole_forward"] is True and row["whole_inverse"] is True
        report["published_ssa_source_binding"] = ssa
        report["published_ssa_source_suites_reexecuted"] = False
        assert child["new_jiffies_clock_integration_controls"] == 15
        assert child["clock_hz_original_source26_reexecuted"] is False
        assert child["clock_hz_independent_adapter16_reexecuted"] is False
        assert child["clock_hz_source26_commit"] == "3c7ac1990802abe9cb454a1453e825d578123b0b"
        assert child["clock_hz_source26_report"] == "3bad2b9d0dc61624275ec323edc76fc140f4384c"
        assert child["clock_hz_source26_root_peer"] == "9a8ad1a72898fb845d3fd3c8db99003d1d71a3b6"
        assert child["clock_hz_adapter16_corrected_commit"] == "68e55768561beff385c221d11e85af73653f0fe0"
        assert child["clock_hz_prior_control_parent"] == "d7030c3e1484cf082dda4150fd368e2cdf32bfd3"
        assert child["clock_hz_current_input_count"] == EXPECTED_INPUT_COUNT
        assert child["clock_hz_actual_native_calls"] == 0 and child["clock_hz_corpus_vectors"] == 53892
        assert child["clock_hz_native_plan_calls"] == 431136
        assert child["clock_hz_native_plan_journal_events"] == 862272
        assert child["clock_hz_native_plan_alignments"] == list(range(8))
        assert child["clock_hz_native_plan_complete_root_span_bytes"] == 33804624
        assert child["clock_hz_native_plan_successes"] == 429696
        assert child["clock_hz_native_plan_refusals"] == 1440
        assert child["clock_hz_ci_matrix_configured"] is True
        assert child["clock_hz_ci_job_observed"] is False
        assert child["clock_hz_launcher_source_inputs"] == 45
        assert child["clock_hz_launcher_original_lists"] == 8
        assert child["clock_hz_launcher_source_tests"] == 26
        exports = ("native_linux_jiffies_to_timespec64_hz_v1",
                   "native_linux_jiffies_to_clock_t_hz_v1",
                   "native_linux_clock_t_to_jiffies_hz_v1",
                   "native_linux_jiffies_64_to_clock_t_hz_v1")
        assert child["clock_hz_output_bytes_by_export"] == dict(zip(exports, (16,8,8,8)))
        assert child["clock_hz_metadata_bytes"] == 1312
        assert child["clock_hz_full_raw_value_and_signed_clock_patterns_retained"] is True
        clock_synthetic = child["clock_hz_synthetic_observer"]
        assert clock_synthetic["rows"] == clock_synthetic["mutable_view_observations"] == 431136
        assert clock_synthetic["complete_synthetic_root_span_bytes"] == 33804624
        assert (clock_synthetic["view_successes"],clock_synthetic["view_refusals"]) == (429696,1440)
        assert clock_synthetic["per_entry"] == dict.fromkeys(exports,107784)
        clock_path = Path(clock_synthetic["path"])
        assert within(clock_path,output) is not None and clock_path.resolve() == clock_path
        clock_identity,clock_lines = streamed_jsonl_identity(clock_path)
        assert clock_identity == {key:clock_synthetic[key] for key in ("bytes","sha256","git_blob")}
        assert stat.S_IMODE(clock_path.stat().st_mode) == clock_synthetic["mode"]
        assert clock_lines == 431136
        report["clock_hz_synthetic_observer"] = clock_synthetic
        report["clock_hz_source_pin_count"] = len(child["clock_hz_source_pins"])
        assert report["clock_hz_source_pin_count"] == 51
        assert all(expected[name] == pin for name,pin in child["clock_hz_source_pins"].items())
        assert child["shared21_parent_exact_abi_identity_updates_retained"] == 2
        assert child["retained_parent_control_count"] == 214
        assert child["retained_parent_method_bodies_whole"] == 210
        assert child["parent_methods_with_explicit_complete_restoration"] == 4
        assert child["new_kstrtoull_integration_controls"] == 18
        assert child["kstrtoull_original_source14_reexecuted"] is False
        assert child["kstrtoull_independent_adapter16_reexecuted"] is False
        assert child["kstrtoull_launcher_actual_execution_performed"] is False
        assert child["kstrtoull_original_source14_report"] == "05545dc21857b6fbf3eafa10daf75827bad74a32"
        assert child["kstrtoull_independent_adapter16_report"] == "7997cabd625c0ab14747b0305c7d97487e01b819"
        assert child["kstrtoull_prior_native_packet"] == "68130a7ab8d488d68944a9c87eb9d5fe67e56138"
        assert child["kstrtoull_prior_native_calls"] == child["kstrtoull_prior_saved_rechecked_calls"] == 50808
        assert child["prior_machine_qualification_is_not_new_shared_qualification"] is True
        assert child["kstrtoull_actual_native_calls"] == 0
        assert child["kstrtoull_corpus_vectors"] == 6351
        assert child["kstrtoull_synthetic_target_rows"] == 50808
        assert child["kstrtoull_synthetic_target_root_span_bytes"] == 9592784
        assert child["kstrtoull_ci_matrix_configured"] is True and child["kstrtoull_ci_job_observed"] is False
        assert child["kstrtoull_launcher_source_inputs"] == 28
        assert child["kstrtoull_launcher_original_lists"] == 5
        assert child["kstrtoull_launcher_source_tests"] == 14
        assert child["kstrtoull_prior_control_parent"] == "0523549f861d5853e98bf109de9704136e5344d7"
        unsigned = child["kstrtoull_synthetic_observer"]
        assert unsigned["rows"] == 50808 and unsigned["complete_synthetic_root_span_bytes"] == 9592784
        assert all(type(unsigned[name]) is int and unsigned[name] >= 0
                   for name in ("successes", "invalid", "overflow"))
        assert unsigned["successes"] + unsigned["invalid"] + unsigned["overflow"] == unsigned["rows"]
        unsigned_path = Path(unsigned["path"])
        assert within(unsigned_path, output) is not None and unsigned_path.resolve() == unsigned_path
        unsigned_identity, unsigned_lines = streamed_jsonl_identity(unsigned_path)
        assert unsigned_identity == {key: unsigned[key] for key in ("bytes", "sha256", "git_blob")}
        assert stat.S_IMODE(unsigned_path.stat().st_mode) == unsigned["mode"]
        assert unsigned_lines == 50808
        report["kstrtoull_synthetic_observer"] = unsigned
        report["kstrtoull_source_pin_count"] = len(child["kstrtoull_source_pins"])
        assert report["kstrtoull_source_pin_count"] == 36
        assert all(expected[name] == pin for name, pin in child["kstrtoull_source_pins"].items())
        report["kstrtoull_historical_qualification_reference"] = {
            "packet": child["kstrtoull_prior_native_packet"],
            "historical_host_calls": 50808, "historical_saved_returns": 50808,
            "new_calls": 0, "new_launcher_source14_runs": 0}
        assert child["source_revision"] == "kstr-conversions-shared25-source-r1"
        assert child["retained_parent_tests"] == 232
        assert child["retained_parent_explicit_methods"] == 204
        assert child["parent_explicit_methods_whole_unchanged"] == 200
        assert child["parent_explicit_methods_with_complete_parent_restoration"] == 4
        assert child["retained_prior_adapter_methods"] == 28
        assert child["new_kstr_conversions_integration_controls"] == 24
        assert child["kstr_conversions_declared_inputs"] == EXPECTED_INPUT_COUNT
        assert child["kstr_conversions_original_source19_source22_reexecuted"] is False
        assert child["kstr_conversions_original_adapter19_adapter22_reexecuted"] is False
        assert child["kstr_conversions_current_launcher_executions"] == 0
        assert child["kstr_conversions_actual_native_calls"] == 0
        assert child["kstr_conversions_future_native_plan"] == {"kstrtoll":102112,"kstrto32":149360}
        assert child["kstr_conversions_future_launcher_declared_paths"] == {"kstrtoll":29,"kstrto32":31}
        assert child["kstr_conversions_future_launcher_source_tests"] == {"kstrtoll":19,"kstrto32":22}
        assert child["kstr_conversions_whole_native_unchanged_functions"] == 35
        assert child["kstr_conversions_guarded_root_whole_unchanged"] is True
        assert child["kstr_conversions_validator_exact_json_types"] is True
        conversion_pins = child["kstr_conversions_current_source_pins"]
        assert len(conversion_pins) == 63
        assert all(expected[name] == pin for name, pin in conversion_pins.items())
        conversion_rows = child["kstr_conversions_synthetic_observers"]
        assert set(conversion_rows) == {"kstrtoll","kstrto32"}
        conversion_plans = {
            "kstrtoll": (102112,18345960,{"native_linux_kstrtoll_v1":102112}),
            "kstrto32": (149360,26826904,{"native_linux_kstrtouint_v1":74640,
                                       "native_linux_kstrtoint_v1":74720}),
        }
        for component, (row_count, span, exports) in conversion_plans.items():
            observed = conversion_rows[component]
            assert observed["rows"] == row_count
            assert observed["complete_synthetic_root_span_bytes"] == span
            assert observed["by_entry"] == exports
            assert all(type(observed[key]) is int and observed[key] >= 0
                       for key in ("successes","invalid","overflow"))
            assert observed["successes"] + observed["invalid"] + observed["overflow"] == row_count
            path = Path(observed["path"])
            assert within(path,output) is not None and path.resolve() == path
            actual, lines = streamed_jsonl_identity(path)
            assert actual == {key:observed[key] for key in ("bytes","sha256","git_blob")}
            assert stat.S_IMODE(path.stat().st_mode) == observed["mode"]
            assert lines == row_count
        refusals = child["kstr_conversions_strict_json_refusals"]
        assert refusals["rows"] == 9952
        path = Path(refusals["path"])
        assert within(path,output) is not None and path.resolve() == path
        actual, lines = streamed_jsonl_identity(path)
        assert actual == {key:refusals[key] for key in ("bytes","sha256","git_blob")}
        assert stat.S_IMODE(path.stat().st_mode) == refusals["mode"] and lines == 9952
        report["kstr_conversions_synthetic_observers"] = conversion_rows
        report["kstr_conversions_strict_json_refusals"] = refusals
        report["kstr_conversions_current_source_pins"] = conversion_pins
        report["kstr_conversions_original_source19_source22_reexecuted"] = False
        report["kstr_conversions_original_adapter19_adapter22_reexecuted"] = False
        report["kstr_conversions_current_launcher_executions"] = 0
        report["kstr_conversions_actual_native_calls"] = 0
        assert child["current_static_git"] == "8ee2dcae191015a71a8301a4559e853da09a16a6"
        assert child["source_inputs"] == before and child["source_inputs_unchanged"] is True
        assert child["actual_forbidden_execution_events"] == []
        report["project_reads_during_controls"] = sorted(project_reads)
        after = inventory(root, expected)
        report["source_inputs_after"] = after
        assert before == after and project_reads == set(expected)
        report["project_reads_all"] = sorted(project_reads)
        report["loaded_project_modules"] = {}
        for name, module in sorted(sys.modules.items()):
            location = getattr(module, "__file__", None)
            if location:
                path = Path(location).resolve()
                relative = within(path, root)
                if relative is not None:
                    key = relative.as_posix()
                    assert key in ALLOWED_PROJECT_PYTHON
                    report["loaded_project_modules"][name] = {"path": key, **expected[key]}
        assert not blocked and not forbidden_modules.intersection(sys.modules)
        report["scope"] = "Original232 retained as200 whole explicit methods,4 complete-parent restorations,and28 original adapter methods;24 new direct controls inspect the actual25-component tuple and strict JSON schema. Original fourteen raw streams remain complete; signed102112,two-export32 149360,and9952 strict JSON counterexamples are new synthetic data only. Original source19/22 and adapter19/22 suites and current launcher19/22 are not executed. Snapshot/readback461 is the declared source-control inventory,not a native build closure. Actual reads/modules are measured here; historical private native results remain separate."
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "FAIL"
        report["error"] = repr(exc)
        report["traceback"] = traceback.format_exc()
        (output / "failure.txt").write_text(report["traceback"])
        try:
            report["source_inputs_after"] = inventory(root, expected)
        except BaseException as nested:
            report["after_inventory_error"] = repr(nested)
    finally:
        active["on"] = False
        builtins.__import__ = original_import
    report["blocked_events"] = blocked
    report["source_inputs_unchanged"] = bool(before) and before == report.get("source_inputs_after")
    report["project_reads_all"] = sorted(project_reads)
    report["finished_monotonic"] = time.monotonic()
    report["streams"] = {name: streamed_regular_identity(path) if path.exists() else None
                         for name, path in (("stdout", stdout_path), ("stderr", stderr_path))}
    report["output_files"] = {}
    for directory, _, names in os.walk(output):
        for name in names:
            path = Path(directory) / name
            if path == output / "report.json":
                continue
            report["output_files"][path.relative_to(output).as_posix()] = {
                **streamed_regular_identity(path), "mode": stat.S_IMODE(path.stat().st_mode)}
    write_json(output / "report.json", report)
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "tests": report["tests"], "inputs": len(expected),
                      "new_machine_execution": report["new_execution"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
