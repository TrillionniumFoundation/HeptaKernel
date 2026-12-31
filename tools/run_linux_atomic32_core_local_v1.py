#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run frozen atomic32 tests with an already-qualified complete CAS32 provider.

No seed restoration or provider qualification command is part of this entry.
--plan-only does not validate a provider or execute any command.
--readback-only reads an existing campaign without calling generated images.
"""
from __future__ import annotations
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Atomic32 local campaign requires assertions")
sys.dont_write_bytecode = True
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import signal
import stat
import subprocess
import time
import traceback
import types

SCHEMA = "heptakernel.atomic32-core-local-campaign.v1"
FREEZE_SCHEMA = "heptakernel.atomic32-core-local-source-freeze.v1"
PROFILE = "hepta.hia.program.kcas32.v1"
COUNTERS = ("hia_compiler_invocations", "reference_c_compiler_invocations",
            "native_subject_calls", "native_reference_calls")
VARIANTS = ("correct", "fetch-add-returns-new", "try-cmpxchg-drops-expected")
RUNNER = "tools/run_linux_atomic32_core_local_v1.py"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def payload(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob_sha1=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def raw_file(path):
    path = Path(path).absolute()
    require(path == path.resolve(strict=True), "Non-canonical input: " + str(path))
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "Regular single-link input: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields), "Input changed during read")
    require(len(raw) == before.st_size, "Input size changed")
    return raw

def identity(path):
    path = Path(path).resolve(strict=True)
    return dict(path=str(path), mode=stat.S_IMODE(path.stat().st_mode), **payload(raw_file(path)))

def put(path, raw, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)
    return identity(path)

def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")

def read(path):
    return json.loads(raw_file(path))

def save(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".pending")
    with temporary.open("wb") as stream:
        stream.write(json_bytes(value))
        stream.flush()
        os.fsync(stream.fileno())
    temporary.chmod(0o600)
    os.replace(temporary, path)

def load_module(name, path):
    module = types.ModuleType(name)
    module.__file__ = str(Path(path).resolve(strict=True))
    exec(compile(raw_file(path), module.__file__, "exec", dont_inherit=True), module.__dict__)
    return module

def source_check(source, manifest):
    require(manifest["schema"] == FREEZE_SCHEMA, "Source-freeze schema")
    source = Path(source).resolve(strict=True)
    expected = {}
    for row in manifest["files"]:
        name = row["path"]
        require(isinstance(name, str) and str(PurePosixPath(name)) == name and
                not PurePosixPath(name).is_absolute() and ".." not in PurePosixPath(name).parts,
                "Source relative path")
        require(name not in expected, "Duplicate source path")
        actual = identity(source / name)
        require({key: actual[key] for key in ("bytes", "sha256", "git_blob_sha1", "mode")} ==
                {key: row[key] for key in ("bytes", "sha256", "git_blob_sha1", "mode")},
                "Source identity changed: " + name)
        expected[name] = actual
    observed = []
    for path in source.rglob("*"):
        mode = path.lstat().st_mode
        require(not stat.S_ISLNK(mode), "Source symlink")
        if stat.S_ISREG(mode):
            observed.append(path.relative_to(source).as_posix())
        else:
            require(stat.S_ISDIR(mode), "Source special file")
    require(sorted(observed) == sorted(expected), "Complete source inventory")
    return expected

def copy_regular_tree(original, target):
    """Copy ordinary files with exact modes; never execute a copied file."""
    original = Path(original).resolve(strict=True)
    target = Path(target)
    require(not target.exists(), "Copy destination already exists")
    target.mkdir(mode=0o700)
    directories, files = [], []
    for path in sorted(original.rglob("*")):
        mode = path.lstat().st_mode
        require(not stat.S_ISLNK(mode), "Tree symlink: " + str(path))
        name = path.relative_to(original).as_posix()
        if stat.S_ISDIR(mode):
            directories.append((name, stat.S_IMODE(mode)))
        else:
            require(stat.S_ISREG(mode), "Tree special file: " + str(path))
            files.append(name)
    files.sort()
    directories.sort()
    for name, _ in directories:
        (target / name).mkdir(parents=True, exist_ok=True, mode=0o700)
    inventory = {}
    for name in files:
        old = identity(original / name)
        raw = raw_file(original / name)
        require(payload(raw) == {key: old[key] for key in ("bytes", "sha256", "git_blob_sha1")}, "Copy input changed")
        new = put(target / name, raw, old["mode"])
        require(all(old[key] == new[key] for key in ("bytes", "sha256", "git_blob_sha1", "mode")), "Copy identity")
        inventory[name] = dict(original=old, retained=new)
    for name, mode in reversed(directories):
        (target / name).chmod(mode)
    target.chmod(stat.S_IMODE(original.stat().st_mode))
    require(sorted(p.relative_to(original).as_posix() for p in original.rglob("*") if p.is_file()) == files,
            "Original tree inventory changed")
    for row in inventory.values():
        require(identity(row["original"]["path"]) == row["original"] and
                identity(row["retained"]["path"]) == row["retained"], "Copied tree changed")
    return inventory

def provider_check(path, source, manifest):
    path = Path(path).resolve(strict=True)
    for name, wanted in manifest["expected_provider"].items():
        actual = identity(path / name)
        require(all(actual[key] == wanted[key] for key in ("bytes", "sha256", "git_blob_sha1", "mode")),
                "Qualified provider identity: " + name)
    validator = load_module("_atomic32_local_provider", source / "tools/qualify_hia_kernel_cas32_v1.py")
    admission = validator.validate_compiler(path)
    require(admission["status"] == "PASS" and admission["profile"] == PROFILE, "Qualified CAS32 profile")
    require(admission["new_compiler_invocations"] == admission["new_native_subject_invocations"] == 0,
            "Read-only provider admission")
    require(admission["compiler_sha256"] == manifest["expected_provider"]["compiler"]["sha256"],
            "Qualified compiler pin")
    return admission

def component_plans(root, source, decoder):
    plans = decoder.plans(root, source)
    require([row["label"] for row in plans[:2]] == ["restore-seed", "qualify-provider"], "Upstream plan prefix")
    result = plans[2:]
    wanted = ["source"]
    for variant in VARIANTS:
        wanted += [variant + "-build", variant + "-native"]
    wanted += ["guard-" + entry + "-" + flag for flag in ("O", "OO") for entry in ("source", "build", "native")]
    require([row["label"] for row in result] == wanted and len(result) == 13, "Component-only command plan")
    return result

def zero_counts():
    return {key: dict(value=0, known=True) for key in COUNTERS}

def unknown_counts():
    return {key: dict(value=None, known=False) for key in COUNTERS}

def totals(commands):
    result = {}
    for key in COUNTERS:
        values = [row["counts"][key] for row in commands]
        known = all(item["known"] for item in values)
        subtotal = sum(item["value"] for item in values if item["known"])
        result[key] = dict(value=subtotal if known else None, known=known, known_subtotal=subtotal)
    return result

def inner_counts(root, row):
    """Require a printed inner terminal summary, not its initial FAIL report."""
    label = row["label"]
    if label == "source" or label.startswith("guard-"):
        return dict(counts=zero_counts(), inner_terminal_required=False)
    phase = "build" if label.endswith("-build") else "native"
    require(label.endswith("-" + phase), "Component phase")
    variant = label[:-(len(phase) + 1)]
    require(variant in VARIANTS, "Variant")
    report_path = root / "atomic32-core" / variant / phase / "report.json"
    result = dict(counts=unknown_counts(), inner_terminal_required=True, terminal_verified=False,
                  partial_report=None, reported_partial_counts={})
    if not row["started"]:
        if not row.get("launch_attempted") or row.get("launch_failed_before_start"):
            result["counts"] = zero_counts()
        else:
            result["diagnostic"] = "OUTER_START_STATE_UNKNOWN_AFTER_LAUNCH_ATTEMPT"
        return result
    if not report_path.is_file():
        result["diagnostic"] = "NO_INNER_REPORT_AFTER_STARTED_OUTER_COMMAND"
        return result
    try:
        document = read(report_path)
        result["partial_report"] = identity(report_path)
        result["reported_partial_counts"] = {key: document.get(key) for key in COUNTERS}
        result["reported_native_call_count_known"] = document.get("native_call_count_known")
        require(row["exit_code"] is not None and not row["timed_out"] and row["stdout_captured"],
                "No normal outer terminal")
        require(identity(row["stdout"]["path"]) == row["stdout"], "Outer stdout identity")
        lines = [line for line in raw_file(row["stdout"]["path"]).splitlines() if line.strip()]
        require(bool(lines), "No inner terminal summary in outer stdout")
        summary = json.loads(lines[-1])
        if phase == "build":
            keys = ("status", "hia_compiler_invocations", "native_subject_calls", "guest_executions")
            require(document["schema"] == "heptakernel.linux-atomic32-core-build.v1", "Build schema")
        else:
            keys = ("status", "native_subject_calls", "native_reference_calls", "native_call_count_known",
                    "hia_compiler_invocations", "reference_c_compiler_invocations", "guest_executions")
            require(document["schema"] == "heptakernel.linux-atomic32-core-native.v1", "Native schema")
        require(summary == {key: document[key] for key in keys} and summary["status"] in ("PASS", "FAIL"),
                "Exact inner terminal summary")
        require(document["guest_executions"] == 0, "No guest")
        for command in document["commands"]:
            require(not command["started"] or type(command["exit_code"]) is int, "Unfinished nested command")
        counts = zero_counts()
        require(type(document["hia_compiler_invocations"]) is int and document["hia_compiler_invocations"] >= 0,
                "HIA process count")
        counts["hia_compiler_invocations"]["value"] = document["hia_compiler_invocations"]
        if phase == "build":
            require(document["native_subject_calls"] == 0, "Builder subject count")
        else:
            require(type(document["reference_c_compiler_invocations"]) is int and
                    document["reference_c_compiler_invocations"] >= 0, "C process count")
            counts["reference_c_compiler_invocations"]["value"] = document["reference_c_compiler_invocations"]
            require(type(document["native_call_count_known"]) is bool, "Native count known flag")
            for key in ("native_subject_calls", "native_reference_calls"):
                if document["native_call_count_known"]:
                    require(type(document[key]) is int and document[key] >= 0, "Actual returned-call count")
                    counts[key]["value"] = document[key]
                else:
                    counts[key] = dict(value=None, known=False)
        result.update(counts=counts, terminal_verified=True, terminal_summary=summary)
    except BaseException as error:
        result["diagnostic"] = repr(error)
    return result

def process_identity(pid):
    try:
        raw = Path("/proc/%d/stat" % pid).read_text()
    except FileNotFoundError:
        return None
    end = raw.rfind(")")
    require(end > 0, "Process stat shape")
    fields = raw[end + 2:].split()
    return dict(pid=pid, start_ticks=int(fields[19]), state=fields[0])

def discover_children(root_pid, tracked):
    """Track only descendants of the subprocess we just created."""
    pending = [root_pid]
    seen = set()
    while pending:
        pid = pending.pop()
        if pid in seen:
            continue
        seen.add(pid)
        current = process_identity(pid)
        if current is None:
            continue
        previous = tracked.get(pid)
        require(previous is None or previous["start_ticks"] == current["start_ticks"], "Owned PID reused")
        tracked[pid] = current
        try:
            children = Path("/proc/%d/task/%d/children" % (pid, pid)).read_text().split()
        except FileNotFoundError:
            continue
        pending.extend(int(child) for child in children)

def stop_owned(process, tracked):
    if process is None:
        return dict(process_group_stopped=True, tracked_processes_stopped=True)
    try:
        discover_children(process.pid, tracked)
    except FileNotFoundError:
        pass
    for pid, original in sorted(tracked.items(), reverse=True):
        if pid == process.pid:
            continue
        current = process_identity(pid)
        if current is not None and current["start_ticks"] == original["start_ticks"] and current["state"] != "Z":
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    if process.poll() is None:
        process.wait(timeout=10)
    group_stopped = False
    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        group_stopped = True
    live = []
    for pid, original in tracked.items():
        current = process_identity(pid)
        if current is not None and current["start_ticks"] == original["start_ticks"] and current["state"] != "Z":
            live.append(pid)
    return dict(process_group_stopped=group_stopped, tracked_processes_stopped=not live,
                still_live_owned_pids=live)

def pure_readback(root):
    source = root / "source"
    manifest = read(root / "inputs/source-freeze.json")
    inputs = source_check(source, manifest)
    own = identity(__file__)
    require(all(own[key] == inputs[RUNNER][key] for key in
                ("bytes", "sha256", "git_blob_sha1", "mode")), "Readback runner identity")
    decoder = load_module("_atomic32_local_ci_reader", source / "tools/read_linux_atomic32_core_ci_v1.py")
    native = decoder.load_module("_atomic32_local_native_reader", source / "tests/test_linux_atomic32_core_v1.py")
    admission = provider_check(root / "provider", source, manifest)
    operation = read(root / "operation.json")
    require(operation["schema"] == SCHEMA and operation["provider_admission"] == admission, "Campaign provider binding")
    plans = component_plans(root, source, decoder)
    require(len(operation["commands"]) == len(plans), "Complete command inventory")
    reconstructed = []
    for row, plan in zip(operation["commands"], plans):
        for key in ("label", "argv", "timeout_seconds"):
            require(row[key] == plan[key], "Command plan binding: " + key)
        require(row["cwd"] == str(source) and row["started"] and
                row["exit_code"] == plan["exit_code"] and not row["timed_out"] and
                row["process_group_stopped"] and row["tracked_processes_stopped"], "Command terminal")
        require(row["stdout_captured"] and row["stderr_captured"], "Complete streams")
        for key in ("stdout", "stderr", "argv_file", "exitcode_file"):
            require(identity(row[key]["path"]) == row[key], "Command artifact identity")
        require(json.loads(raw_file(row["argv_file"]["path"])) == row["argv"], "Saved argv")
        require(raw_file(row["exitcode_file"]["path"]) == (str(row["exit_code"]) + "\n").encode(), "Saved exit")
        observed = inner_counts(root, row)
        require(observed == row["inner_observation"] and observed["counts"] == row["counts"], "Count readback")
        require(all(value["known"] for value in observed["counts"].values()), "Unknown nested execution count")
        if "inner_report_snapshot" in row:
            require(identity(row["inner_report_snapshot"]["path"]) == row["inner_report_snapshot"], "Inner snapshot identity")
            require(raw_file(row["inner_report_snapshot"]["path"]) ==
                    raw_file(observed["partial_report"]["path"]), "Original inner report unchanged")
        if "guard_output" in plan:
            require(raw_file(row["stdout"]["path"]) == b"" and
                    raw_file(row["stderr"]["path"]).decode() == plan["guard_stderr"], "Guard exact streams")
            require(not Path(plan["guard_output"]).exists(), "Guard output absent")
        reconstructed.append(row)
    variants = [decoder.verify_variant(root, source, variant, native) for variant in VARIANTS]
    total = totals(reconstructed)
    require(total["hia_compiler_invocations"] == dict(value=6, known=True, known_subtotal=6), "Six component HIA compiles")
    require(total["reference_c_compiler_invocations"] == dict(value=3, known=True, known_subtotal=3), "Three C oracle compiles")
    for key, name in (("native_subject_calls", "observed_subject_calls"),
                      ("native_reference_calls", "observed_reference_calls")):
        observed = sum(row[name] for row in variants)
        require(total[key] == dict(value=observed, known=True, known_subtotal=observed), "Returned-call total")
    require(total == operation["totals"], "Stored totals")
    source_check(source, manifest)
    require(provider_check(root / "provider", source, manifest) == admission, "Final provider readback")
    return dict(schema="heptakernel.atomic32-core-local-readback.v1", status="PASS",
                variants=variants, totals=total, provider_admission=admission,
                preexisting_provider_evidence_not_counted_as_new=True,
                component_command_count=13, guards=6,
                new_hia_compiler_invocations=0, new_c_compiler_invocations=0,
                new_native_subject_calls=0, new_guest_executions=0)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--source-manifest", type=Path)
    parser.add_argument("--provider", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--plan-only", action="store_true")
    modes.add_argument("--readback-only", action="store_true")
    args = parser.parse_args()
    require(Path(sys.executable).resolve() == Path("/usr/bin/python3").resolve(), "Use /usr/bin/python3")
    require(all(hasattr(fcntl, key) for key in
                ("F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_WRITE", "F_GET_SEALS", "F_ADD_SEALS")),
            "Required native memfd seal constants")
    root = args.output.resolve()
    if args.readback_only:
        print(json.dumps(pure_readback(root), sort_keys=True))
        return 0
    require(args.source_manifest is not None and args.provider is not None, "Source manifest and complete provider required")
    source_input = args.source_root.resolve(strict=True)
    manifest_path = args.source_manifest.resolve(strict=True)
    manifest = read(manifest_path)
    original_source = source_check(source_input, manifest)
    own = identity(__file__)
    require(all(own[key] == original_source[RUNNER][key] for key in
                ("bytes", "sha256", "git_blob_sha1", "mode")), "Executing runner identity")
    require(not root.exists(), "Fresh campaign output required")
    require(not root.is_relative_to(source_input) and not source_input.is_relative_to(root), "Source/output separation")
    provider_input = args.provider.resolve(strict=not args.plan_only)
    require(not root.is_relative_to(provider_input) and not provider_input.is_relative_to(root), "Provider/output separation")
    decoder = load_module("_atomic32_local_plan_reader", source_input / "tools/read_linux_atomic32_core_ci_v1.py")
    if args.plan_only:
        print(json.dumps(dict(status="PLAN_ONLY", source_manifest=identity(manifest_path),
            intended_provider=str(provider_input), plans=component_plans(root, root / "source", decoder),
            new_compiler_invocations=0, new_native_subject_calls=0), sort_keys=True))
        return 0
    root.mkdir(mode=0o700)
    report = dict(schema=SCHEMA, status="FAIL", phase="input-freeze", commands=[], totals=totals([]),
                  source_manifest=identity(manifest_path), source_input=str(source_input),
                  original_provider=str(provider_input), preexisting_provider_evidence_not_counted_as_new=True,
                  provider_new_compiler_invocations=0, provider_new_native_subject_invocations=0,
                  guest_executions=0, default_runtime_adopted=False, full_linux_acceptance="HOLD")
    report_path = root / "operation.json"
    commands = root / "commands"
    commands.mkdir(mode=0o700)
    def snapshot():
        report["totals"] = totals(report["commands"])
        save(report_path, report)
    def run(plan):
        row = dict(label=plan["label"], argv=plan["argv"], cwd=str(root / "source"),
                   timeout_seconds=plan["timeout_seconds"], expected_exit_code=plan["exit_code"],
                   started=False, launch_attempted=False, launch_failed_before_start=False,
                   exit_code=None, timed_out=False, stdout_captured=False, stderr_captured=False,
                   process_group_stopped=False, tracked_processes_stopped=False,
                   stdin_policy="DEVNULL", start_new_session=True, counts=zero_counts())
        report["commands"].append(row)
        label = row["label"]
        row["argv_file"] = put(commands / (label + ".argv.json"), json_bytes(row["argv"]))
        snapshot()
        if "guard_output" in plan:
            require(not Path(plan["guard_output"]).exists(), "Guard output exists before launch")
        process, tracked = None, {}
        began = time.monotonic_ns()
        stdout = stderr = None
        try:
            row["launch_attempted"] = True
            if label.endswith("-build") or label.endswith("-native"):
                row["counts"] = unknown_counts()
            snapshot()
            process = subprocess.Popen(row["argv"], cwd=root / "source", stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            row["started"] = True
            row["pid"] = process.pid
            snapshot()
            deadline = time.monotonic() + plan["timeout_seconds"]
            while True:
                discover_children(process.pid, tracked)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    row["timed_out"] = True
                    row.update(stop_owned(process, tracked))
                    stdout, stderr = process.communicate(timeout=10)
                    break
                try:
                    stdout, stderr = process.communicate(timeout=min(1.0, remaining))
                    break
                except subprocess.TimeoutExpired:
                    continue
            row["exit_code"] = process.returncode
        except BaseException as error:
            row["execution_error"] = repr(error)
            if process is None and isinstance(error, OSError):
                row["launch_failed_before_start"] = True
            raise
        finally:
            if process is not None:
                try:
                    row.update(stop_owned(process, tracked))
                    if stdout is None or stderr is None:
                        stdout, stderr = process.communicate(timeout=10)
                    row["exit_code"] = process.returncode
                except BaseException as error:
                    row["cleanup_error"] = repr(error)
            for name, raw in (("stdout", stdout), ("stderr", stderr)):
                if raw is not None:
                    row[name] = put(commands / (label + "." + name), raw)
                    row[name + "_captured"] = True
            if row["exit_code"] is not None:
                row["exitcode_file"] = put(commands / (label + ".exitcode"),
                    (str(row["exit_code"]) + "\n").encode())
            row["tracked_owned_processes"] = list(tracked.values())
            row["duration_monotonic_ns"] = time.monotonic_ns() - began
            observation = inner_counts(root, row)
            row["inner_observation"] = observation
            row["counts"] = observation["counts"]
            if observation.get("partial_report") is not None:
                row["inner_report_snapshot"] = put(commands / (label + ".inner-report.json"),
                    raw_file(observation["partial_report"]["path"]))
            snapshot()
        require(row["started"] and row["process_group_stopped"] and row["tracked_processes_stopped"] and
                not row["timed_out"], "Command did not stop normally: " + label)
        require(row["exit_code"] == plan["exit_code"], "Unexpected outer exit: " + label)
        require(all(value["known"] for value in row["counts"].values()), "Unknown inner execution count: " + label)
        if "guard_output" in plan:
            require(stdout == b"" and stderr.decode() == plan["guard_stderr"], "Guard exact streams")
            require(not Path(plan["guard_output"]).exists(), "Guard created output")
            row["guard_refused_before_output"] = True
        snapshot()
        print(json.dumps(dict(label=label, exit_code=row["exit_code"], counts=row["counts"]), sort_keys=True), flush=True)
    snapshot()
    try:
        put(root / "inputs/source-freeze.json", raw_file(manifest_path))
        report["source_copy"] = copy_regular_tree(source_input, root / "source")
        source_check(root / "source", manifest)
        admission = provider_check(provider_input, root / "source", manifest)
        report["provider_admission"] = admission
        report["provider_copy"] = copy_regular_tree(provider_input, root / "provider")
        require(provider_check(root / "provider", root / "source", manifest) == admission, "Copied provider admission")
        report["phase"] = "component-commands"
        snapshot()
        decoder = load_module("_atomic32_local_frozen_plan_reader", root / "source/tools/read_linux_atomic32_core_ci_v1.py")
        for plan in component_plans(root, root / "source", decoder):
            run(plan)
        report["phase"] = "pure-readback"
        snapshot()
        observed = pure_readback(root)
        report["readback"] = put(root / "readback.json", json_bytes(observed))
        require(source_check(source_input, manifest) == original_source, "Original source changed")
        require(provider_check(provider_input, root / "source", manifest) == admission, "Original provider changed")
        report["source_inputs_unchanged"] = report["provider_input_unchanged"] = True
        report["phase"] = "complete"
        report["status"] = "PASS"
    except BaseException as error:
        report.update(error=repr(error), traceback=traceback.format_exc())
    finally:
        snapshot()
    print(json.dumps(dict(status=report["status"], phase=report["phase"], totals=report["totals"],
        provider_new_compiler_invocations=0, provider_new_native_subject_invocations=0,
        guest_executions=0), sort_keys=True))
    return 0 if report["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
