#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce 13 released compilers and run the original current102 stat campaigns.

Every producer and verifier runs as an unchanged isolated CLI. The separate
pack command retains actual success, failure or interruption without changing
the run's outcome. Source tests never count as compiler or guest execution.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Current102 CI qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from runtime_build_processes import stop_process_group, wait_without_reaping

SCHEMA = "heptakernel.current102-stat-cold-ci.v1"
CONSUMER_SCHEMA = "heptakernel.disk-init-getcwd-owned-current-stat-qualification.v1"
CACHE_SCHEMA = "heptakernel.disk-init-getcwd-owned-current-revision.v1"
IMAGE_SCHEMA = "heptakernel.disk-init-getcwd-owned-current-linked-image.v1"
TRANSPORT_SCHEMA = "heptakernel.disk-init-getcwd-owned-current-transport-proof.v1"
PROFILES = ("metadata", "owned-paths")
EXPECTED_COUNTS = {"metadata": (146, 90), "owned-paths": (122, 70)}
RUN_BUDGET = 294 * 60
PROFILE_TIMEOUT = 7200
REPLAY_TIMEOUT = 3600
CORE_COMMIT = "f33d8da316de8fdf27b504371f1a5310997ff548"
KERNEL_COMMIT = "565ee9bb13c06e6aaf748611747617379b76c4c2"
LOCKS = {
    "core": "hia-toolchain-lock.json",
    "kernel": "hia-kernel-toolchain-lock.json",
    "views": "hia-link-views-toolchain-lock.json",
    "subviews": "hia-link-subviews-toolchain-lock.json",
    "disjoint": "hia-link-disjoint-toolchain-lock.json",
    "capture": "hia-syscall-capture-toolchain-lock.json",
    "user-frame": "hia-user-frame-toolchain-lock.json",
    "irq": "hia-irq-user-toolchain-lock.json",
    "vm-views": "hia-vm-views-toolchain-lock.json",
    "user-views": "hia-user-views-toolchain-lock.json",
    "anoncall": "hia-anoncall/toolchain-lock.json",
    "bootcall": "hia-bootcall/toolchain-lock.json",
    "timercall": "hia-timercall/toolchain-lock.json",
}
COMPILER_FLAGS = {
    "core": "core-compiler", "kernel": "kernel-compiler-dir",
    "views": "views-compiler-dir", "subviews": "subviews-compiler-dir",
    "disjoint": "disjoint-compiler-dir", "capture": "capture-compiler-dir",
    "user-frame": "user-frame-compiler-dir", "irq": "irq-compiler-dir",
    "vm-views": "vm-views-compiler-dir", "user-views": "user-views-compiler-dir",
    "anoncall": "anoncall-compiler-dir", "bootcall": "bootcall-compiler-dir",
    "timercall": "timercall-compiler-dir",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "Duplicate JSON key: " + key)
        result[key] = value
    return result


def read_json(path):
    def invalid(value):
        raise ValueError("Non-finite JSON value: " + value)
    return json.loads(Path(path).read_bytes(), object_pairs_hook=pairs, parse_constant=invalid)


def digest_file(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def identity(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path and not path.is_symlink()
            and stat.S_ISREG(path.stat().st_mode), "Expected a canonical regular file: " + str(path))
    return dict(path=str(path), bytes=path.stat().st_size, sha256=digest_file(path))


def read_receipt(row):
    require(type(row) is dict and set(row) == {"path", "bytes", "sha256"},
            "Receipt fields differ")
    require(type(row["bytes"]) is int and row["bytes"] >= 0, "Receipt size differs")
    require(identity(row["path"]) == row, "Receipt changed: " + row["path"])
    return Path(row["path"])


def save(path, document):
    path = Path(path)
    temporary = path.with_name(path.name + ".new")
    with temporary.open("w") as stream:
        json.dump(document, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def command(path, *arguments):
    return [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(path), *map(str, arguments)]


def compiler_paths(output):
    return {name: Path(output) / "toolchains" / name for name in LOCKS}


def compiler_binary(name, directory):
    return directory / ("native-compiler-rebuilt-2" if name == "core" else "compiler-rebuilt-2")


def bootstrap_plan(repo, output, core_root, kernel_root):
    repo, output = Path(repo), Path(output)
    directories = compiler_paths(output)
    core = compiler_binary("core", directories["core"])
    rows = []

    def add(name, script, source, flags=()):
        rows.append(dict(name="bootstrap-" + name, profile=name, timeout_seconds=1800,
            argv=command(repo / "tools" / script, "--root", source, *flags,
                         "--output", directories[name])))
    add("core", "bootstrap_hia.py", core_root)
    add("kernel", "bootstrap_hia_kernel_checked.py", kernel_root)
    for name in ("views", "subviews", "disjoint"):
        add(name, "bootstrap_hia_link_" + name + ".py", core_root,
            ("--kernel-compiler-dir", directories["kernel"]))
    for name, script in (("capture", "bootstrap_hia_syscall_capture.py"),
                         ("user-frame", "bootstrap_hia_user_frame.py"),
                         ("irq", "bootstrap_hia_irq_user.py")):
        add(name, script, kernel_root, ("--base-compiler-dir", directories["kernel"]))
    borrowed = []
    for name in ("kernel", "views", "subviews", "disjoint"):
        borrowed.extend(("--" + COMPILER_FLAGS[name], directories[name]))
    for name in ("vm-views", "user-views"):
        add(name, "bootstrap_hia_" + name.replace("-", "_") + ".py", core_root,
            (*borrowed, "--core-compiler", core))
    extended = list(borrowed)
    for name in ("vm-views", "user-views"):
        extended.extend(("--" + COMPILER_FLAGS[name], directories[name]))
    for name in ("anoncall", "bootcall", "timercall"):
        add(name, "bootstrap_hia_" + name + ".py", core_root,
            (*extended, "--core-compiler", core))
        extended.extend(("--" + COMPILER_FLAGS[name], directories[name]))
    require([row["profile"] for row in rows] == list(LOCKS), "Compiler plan order differs")
    return rows


class StageFailed(RuntimeError):
    def __init__(self, row):
        self.row = row
        super().__init__("Stage failed: " + row["name"] + " (exit " + str(row["exit_code"]) + ")")


def interrupt_owned_group(process):
    """Let nested CLI owners clean up their own child sessions before termination."""
    if process is None or process.returncode is not None:
        return
    try:
        state = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if state is None and os.getpgid(process.pid) == process.pid:
            os.killpg(process.pid, signal.SIGINT)
            try:
                wait_without_reaping(process, 5)
            except subprocess.TimeoutExpired:
                pass
    except (ChildProcessError, ProcessLookupError):
        pass


def run_logged(name, argv, directory, cwd, timeout, *, deadline=None, inputs=None):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    budget = min(timeout, deadline - time.monotonic()) if deadline is not None else timeout
    row = dict(name=name, argv=list(map(str, argv)), cwd=str(cwd), status="RUNNING",
               timeout_seconds=timeout, effective_timeout_seconds=max(0, budget),
               inputs=inputs or {}, started_unix=time.time())
    save(directory / "command.json", row)
    started = time.monotonic()
    process = None
    caught = None
    child_code = None
    code = 127
    print(json.dumps(dict(stage=name, status="RUNNING", evidence=str(directory))), flush=True)
    with (directory / "stdout").open("xb") as out, (directory / "stderr").open("xb") as err:
        try:
            if budget <= 0:
                raise subprocess.TimeoutExpired(row["argv"], 0)
            process = subprocess.Popen(row["argv"], cwd=cwd, stdin=subprocess.DEVNULL,
                stdout=out, stderr=err, start_new_session=True)
            row["pid"] = process.pid
            save(directory / "running.json", row)
            wait_without_reaping(process, budget)
            row["owned_group_cleanup_requested"] = stop_process_group(process)
            code = child_code = process.wait()
        except subprocess.TimeoutExpired as error:
            row["timeout_expired"] = True
            interrupt_owned_group(process)
            row["owned_group_cleanup_requested"] = stop_process_group(process)
            child_code = process.returncode if process is not None else None
            code = 124
            caught = error
        except BaseException as error:
            interrupt_owned_group(process)
            row["owned_group_cleanup_requested"] = stop_process_group(process)
            child_code = process.returncode if process is not None else None
            code = 130 if isinstance(error, (KeyboardInterrupt, InterruptedError)) else 127
            caught = error
    row.update(status="PASS" if code == 0 and caught is None else "FAIL", exit_code=code,
               child_exit_code=child_code, finished_unix=time.time(),
               seconds=time.monotonic() - started, stdout=identity(directory / "stdout"),
               stderr=identity(directory / "stderr"))
    if caught is not None:
        row["error"] = repr(caught)
    save(directory / "status.json", row)
    print(json.dumps(dict(stage=name, status=row["status"], exit_code=code,
                          seconds=row["seconds"], evidence=str(directory))), flush=True)
    if row["status"] != "PASS":
        raise StageFailed(row) from caught
    return row


def last_json(stdout):
    lines = Path(stdout).read_text().splitlines()
    require(bool(lines), "The CLI did not publish a JSON result")
    return json.loads(lines[-1], object_pairs_hook=pairs)


def source_files(repo, plan):
    paths = {Path(__file__).resolve(), repo / "tools/runtime_build_processes.py",
             repo / "tools/bootstrap_hia_kernel.py", repo / "tools/archive_qualified_qemu.py",
             repo / "tools/ensure_disk_init_getcwd_owned_current.py",
             repo / "tools/build_disk_init_getcwd_owned_current.py",
             repo / "tools/check_disk_init_getcwd_owned_current_transport.py",
             repo / "tests/test_disk_init_getcwd_owned_current_stat_runtime.py",
             repo / "tests/test_disk_init_getcwd_owned_current_stat_ci.py",
             repo / "tests/disk_init_getcwd_owned_current_stat_runtime_support.py",
             repo / "tests/disk_init_getcwd_owned_current_runtime_support.py",
             repo / ".github/workflows/getcwd-owned-current-stat-runtime.yml"}
    paths.update(Path(row["argv"][4]) for row in plan)
    paths.update(repo / "compatibility" / value for value in LOCKS.values())
    return sorted(paths)


def unchanged(records):
    for row in records.values():
        read_receipt(row)


def qemu_pin(repo):
    tree = ast.parse((repo / "tools/archive_qualified_qemu.py").read_text())
    entries = [node.value for node in tree.body if isinstance(node, ast.Assign)
               and any(isinstance(target, ast.Name) and target.id == "QEMU_SHA256"
                       for target in node.targets)]
    require(len(entries) == 1, "Qualified QEMU pin declaration differs")
    value = ast.literal_eval(entries[0])
    require(type(value) is str and len(value) == 64
            and all(c in "0123456789abcdef" for c in value), "Qualified QEMU pin is malformed")
    return value


def cache_pair(cache, printed):
    """Check publication identities after the original four CLI gates complete."""
    require(printed.get("status") == "VERIFIED" and printed.get("guest_executions") == 0,
            "The original cache wrapper did not complete")
    path = read_receipt(printed["report"])
    require(path.parent.parent == cache / "revisions", "Revision is outside this cold cache")
    require((cache / "current").is_symlink() and (cache / "current").resolve() == path.parent,
            "The cache did not publish its actual completed revision")
    require(set((cache / "revisions").iterdir()) == {path.parent},
            "A cold invocation must create exactly one fresh revision")
    report = read_json(path)
    require(report.get("schema") == CACHE_SCHEMA and report.get("status") == "BUILT"
            and report.get("output") == str(path.parent)
            and report.get("four_independent_cli_stages") is True, "Revision did not pass all four CLI gates")
    required = ("build-source", "verify-source", "build-transport", "verify-transport")
    rows = report.get("stages")
    require(type(rows) is list and len(rows) == 4, "Four CLI stage records are required")
    for name, row in zip(required, rows, strict=True):
        require(row.get("status") == "PASS" and type(row.get("exit_code")) is int
                and row["exit_code"] == 0, "An original cache CLI did not pass")
        require(read_json(path.parent / (name + ".status.json")) == row,
                "Original cache CLI status differs")
        for stream in ("stdout", "stderr"):
            read_receipt(row[stream])
    children = report["children"]
    require(set(children) == {"source_build", "transport", "image_report", "linked", "image"},
            "The complete cache child inventory differs")
    for child in children.values():
        read_receipt(child)
    image_path = read_receipt(children["image_report"])
    proof_path = read_receipt(children["transport"])
    image = read_json(image_path)
    proof = read_json(proof_path)
    require(image.get("schema") == IMAGE_SCHEMA and image.get("status") == "LINKED"
            and image.get("linked_object_count") == 102, "Expected the complete current102 image")
    require(proof.get("schema") == TRANSPORT_SCHEMA and proof.get("status") == "PASS"
            and proof.get("image_report") == children["image_report"],
            "Transport does not bind the completed image")
    for name in ("linked", "image"):
        require(image[name] == children[name], "Published ELF receipt differs")
        read_receipt(image[name])
    require(identity(path) == printed["report"], "Revision changed during publication readback")
    return dict(revision=identity(path), image_report=identity(image_path),
                transport_report=identity(proof_path), linked=image["linked"], image=image["image"])


def completed_profile(path, profile, pair):
    report = read_json(path)
    require(report.get("schema") == CONSUMER_SCHEMA and report.get("status") == "PASS"
            and report.get("profile") == profile, "The actual stat profile did not pass")
    require(report.get("image_report") == pair["image_report"]
            and report.get("transport_report") == pair["transport_report"],
            "Stat profile used a different qualified pair")
    for name, value in (("case_attempts", 4), ("boots", 4), ("guest_executions", 4),
                        ("native_object_count", 102), ("privileged_host_executions", 0)):
        require(type(report.get(name)) is int and report[name] == value, "Stat count differs: " + name)
    calls, metadata = EXPECTED_COUNTS[profile]
    for name, value in (("actual_syscalls", calls), ("completed_returns", calls), ("metadata_calls", metadata)):
        require(type(report.get(name)) is int and report[name] == value, "Stat coverage differs: " + name)
    require(report.get("bounded_owned_stat_qualified") is True
            and report.get("bounded_owned_pathname_qualified") is (profile == "owned-paths")
            and report.get("complete_current_and_transport_verified") is True
            and report.get("all_sources_tools_images_and_disks_reread") is True
            and report.get("full_linux_acceptance") == "HOLD", "Stat admission or scope differs")
    require(type(report.get("results")) is list and len(report["results"]) == 4
            and all(row.get("status") == "PASS" for row in report["results"]),
            "Four actual guest results are required")
    return dict(report=identity(path), profile=profile, guest_executions=4,
                actual_syscalls=calls, completed_returns=calls, metadata_calls=metadata)


def check_replay(result, profile, receipt):
    require(result.get("schema") == CONSUMER_SCHEMA + ".replay" and result.get("status") == "PASS"
            and result.get("profile") == profile and result.get("report") == receipt,
            "Saved replay does not bind this actual stat profile")
    for name, value in (("saved_guest_executions", 4), ("new_guest_executions", 0),
                        ("new_compiler_invocations", 0), ("unchanged_full_oracle_replays", 4)):
        require(type(result.get(name)) is int and result[name] == value, "Saved replay count differs: " + name)
    require(result.get("bounded_owned_stat_qualified") is True
            and result.get("bounded_owned_pathname_qualified") is (profile == "owned-paths")
            and result.get("default_runtime_integrated") is False
            and result.get("full_linux_acceptance") == "HOLD", "Saved replay scope differs")


def partial_observations(output):
    result = {}
    for profile in PROFILES:
        path = output / "guests" / profile / "report.json"
        if not path.is_file():
            continue
        try:
            report = read_json(path)
            require(type(report) is dict and type(report.get("results", [])) is list,
                    "Partial consumer report is malformed")
            result[profile] = dict(report=identity(path), status=report.get("status"),
                case_attempts=report.get("case_attempts"), reported_guest_executions=report.get("guest_executions"),
                completed_case_results=len(report.get("results", [])))
        except (OSError, ValueError, TypeError) as error:
            result[profile] = dict(error=repr(error))
    return result


def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="RUNNING", source_repository=str(ROOT), output=str(output),
                  started_unix=time.time(), compiler_profiles_reproduced=[], stages=[], profiles={},
                  qualified_guest_executions=0, actual_guest_executions=0,
                  runtime_integrated=False, default_runtime_integrated=False, full_linux_acceptance="HOLD")
    deadline = time.monotonic() + RUN_BUDGET
    plan = bootstrap_plan(ROOT, output, args.core_root.resolve(), args.kernel_root.resolve())
    save(output / "command-plan.json", dict(schema=SCHEMA + ".plan", bootstrap=plan,
        consumer_profile_order=list(PROFILES), planned_guest_executions=8,
        planned_saved_replays=2, actual_execution_claimed=False))
    save(output / "report.json", report)

    def stage(name, argv, timeout, inputs=None):
        report["active_stage"] = name
        save(output / "report.json", report)
        try:
            row = run_logged(name, argv, output / "stages" / name, ROOT, timeout,
                             deadline=deadline, inputs=inputs)
        except StageFailed as error:
            report["stages"].append(error.row)
            raise
        report["stages"].append(row)
        save(output / "report.json", report)
        return row

    previous_handlers = {}
    def interrupted(number, frame):
        raise InterruptedError("Runner signal " + str(number))
    try:
        for number in (signal.SIGINT, signal.SIGTERM):
            previous_handlers[number] = signal.signal(number, interrupted)
        require(not any(key.startswith("HEPTA_HIA_") for key in os.environ),
                "Compiler owner selectors are not permitted")
        source_records = {str(path.relative_to(ROOT)): identity(path) for path in source_files(ROOT, plan)}
        report["source_inputs"] = source_records
        snapshot = output / "inputs/source"
        for relative, row in source_records.items():
            destination = snapshot / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(read_receipt(row), destination)
        if args.environment_dir is not None:
            environment = args.environment_dir.resolve()
            require(environment.is_dir(), "Environment evidence directory is missing")
            shutil.copytree(environment, output / "environment", symlinks=False)
        for name, path, commit in (("core", args.core_root.resolve(), CORE_COMMIT),
                                   ("kernel", args.kernel_root.resolve(), KERNEL_COMMIT)):
            head = stage("source-" + name + "-head", ["git", "-C", str(path), "rev-parse", "HEAD"], 60)
            require(Path(head["stdout"]["path"]).read_text().strip() == commit, "Upstream source commit differs")
            clean = stage("source-" + name + "-clean", ["git", "-C", str(path), "status",
                          "--porcelain", "--untracked-files=all"], 60)
            require(not Path(clean["stdout"]["path"]).read_bytes(), "Upstream source is not clean")
        own_head = stage("kernel-source-head", ["git", "-C", str(ROOT), "rev-parse", "HEAD"], 60)
        report["source_commit"] = Path(own_head["stdout"]["path"]).read_text().strip()
        qemu_output = output / "qualified-qemu"
        stage("capture-qualified-qemu", command(ROOT / "tools/archive_qualified_qemu.py",
              "--output", qemu_output), 600)
        qemu_receipt = read_json(qemu_output / "receipt.json")
        require(qemu_receipt.get("status") == "PASS" and qemu_receipt.get("guest_executions") == 0
                and qemu_receipt.get("qemu_sha256") == qemu_pin(ROOT),
                "The original qualified-QEMU capture did not pass")
        qemu = qemu_output / "runtime/run-qemu"
        binary = qemu_output / "runtime/usr/bin/qemu-system-x86_64"
        require(identity(binary)["sha256"] == qemu_pin(ROOT), "Pinned QEMU executable differs")
        report["qemu_capture"] = identity(qemu_output / "receipt.json")
        directories = compiler_paths(output)
        for item in plan:
            stage(item["name"], item["argv"], item["timeout_seconds"])
            name = item["profile"]
            locked = read_json(ROOT / "compatibility" / LOCKS[name])
            actual = identity(compiler_binary(name, directories[name]))
            require(actual["sha256"] == locked["compiler_sha256"], "Released compiler binary differs: " + name)
            report["compiler_profiles_reproduced"].append(dict(profile=name, binary=actual,
                released_lock=source_records["compatibility/" + LOCKS[name]]))
            unchanged(source_records)
        cache = output / "cold-cache"
        require(not cache.exists(), "Cold qualification cannot reuse a prepared cache")
        flags = []
        for name, flag in COMPILER_FLAGS.items():
            value = compiler_binary(name, directories[name]) if name == "core" else directories[name]
            flags.extend(("--" + flag, value))
        cached = stage("cold-cache", command(ROOT / "tools/ensure_disk_init_getcwd_owned_current.py",
                       *flags, "--output", cache), 11040)
        pair = cache_pair(cache, last_json(cached["stdout"]["path"]))
        report["pair"] = pair
        save(output / "report.json", report)
        consumer = ROOT / "tests/test_disk_init_getcwd_owned_current_stat_runtime.py"
        for profile in PROFILES:
            unchanged(source_records)
            for row in pair.values():
                read_receipt(row)
            destination = output / "guests" / profile
            report["actual_guest_executions"] = None
            executed = stage("guest-" + profile, command(consumer, "--profile", profile,
                "--image-report", pair["image_report"]["path"], "--transport-report", pair["transport_report"]["path"],
                "--qemu", qemu, "--qemu-binary", binary, "--output", destination), PROFILE_TIMEOUT, inputs=pair)
            verified = completed_profile(destination / "report.json", profile, pair)
            printed = last_json(executed["stdout"]["path"])
            require(printed.get("status") == "PASS" and printed.get("report") == verified["report"]
                    and printed.get("profile") == profile and printed.get("boots") == 4,
                    "Executed consumer result differs from its report")
            report["profiles"][profile] = verified
            report["qualified_guest_executions"] += 4
            report["actual_guest_executions"] = report["qualified_guest_executions"]
            save(output / "report.json", report)
            replayed = stage("replay-" + profile, command(consumer, "--verify-only", verified["report"]["path"]),
                             REPLAY_TIMEOUT, inputs={"profile": verified["report"], **pair})
            replay = last_json(replayed["stdout"]["path"])
            check_replay(replay, profile, verified["report"])
            report["profiles"][profile]["saved_replay"] = replay
            require(completed_profile(destination / "report.json", profile, pair)["report"] == verified["report"],
                    "Consumer report changed during saved verification")
            unchanged(source_records)
            for row in pair.values():
                read_receipt(row)
        require(len(report["compiler_profiles_reproduced"]) == 13
                and tuple(report["profiles"]) == PROFILES
                and report["qualified_guest_executions"] == 8, "Campaign completion inventory differs")
        report.update(status="PASS", actual_guest_executions=8, actual_syscalls=268,
                      completed_returns=268, metadata_calls=160, saved_oracle_replays=8,
                      saved_replay_new_guest_executions=0, finished_unix=time.time())
        return report
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), finished_unix=time.time())
        raise
    finally:
        report["observed_profile_reports"] = partial_observations(output)
        save(output / "report.json", report)
        for number, handler in previous_handlers.items():
            signal.signal(number, handler)


def tree_entries(output):
    """Record regular bytes, directories and only internal relative symlinks."""
    result = []
    for parent, dirs, files in os.walk(output, followlinks=False):
        for name in sorted([*dirs, *files]):
            path = Path(parent) / name
            relative = path.relative_to(output).as_posix()
            metadata = path.lstat()
            row = dict(path=relative, mode=stat.S_IMODE(metadata.st_mode))
            if stat.S_ISLNK(metadata.st_mode):
                target = os.readlink(path)
                require(not Path(target).is_absolute() and path.resolve().is_relative_to(output),
                        "Archive symlink escapes the completed output: " + relative)
                row.update(kind="symlink", target=target)
            elif stat.S_ISDIR(metadata.st_mode):
                row.update(kind="directory")
            elif stat.S_ISREG(metadata.st_mode):
                row.update(kind="file", bytes=metadata.st_size, sha256=digest_file(path))
            else:
                raise ValueError("Unsupported archive member: " + relative)
            result.append(row)
    return sorted(result, key=lambda row: row["path"])


def pack(output, archive):
    output, archive = Path(output).resolve(), Path(archive).resolve()
    require(output.is_dir() and not archive.exists() and not archive.is_relative_to(output),
            "Use a new archive outside the completed output")
    archive.parent.mkdir(parents=True, exist_ok=True)
    receipt_path = archive.with_suffix(archive.suffix + ".json")
    require(not receipt_path.exists(), "Packing receipt already exists")
    result = dict(schema=SCHEMA + ".archive", status="FAIL", output=str(output),
                  new_guest_executions=0, new_compiler_invocations=0)
    try:
        observed = read_json(output / "report.json")
        rows = tree_entries(output)
        manifest = dict(schema=SCHEMA + ".manifest", original_run_status=observed.get("status"),
                        canonical_output=str(output), members=rows, receipt_paths_rewritten=False,
                        restore_note="Restore payload at canonical_output with the recorded modes and links; "
                        "check out the exact HeptaKernel/core/kernel commits at the original recorded paths. "
                        "Re-run the original saved verifiers. Archive integrity does not qualify a failed run.")
        raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
        partial = archive.with_suffix(archive.suffix + ".partial")
        require(not partial.exists(), "Packing partial already exists")
        with tarfile.open(partial, "w:gz", compresslevel=6) as tar:
            item = tarfile.TarInfo("manifest.json"); item.mode = 0o644; item.size = len(raw)
            tar.addfile(item, io.BytesIO(raw))
            for row in rows:
                path = output / row["path"]
                item = tarfile.TarInfo("payload/" + row["path"])
                item.mode = row["mode"]
                if row["kind"] == "file":
                    item.size = row["bytes"]
                    with path.open("rb") as stream:
                        tar.addfile(item, stream)
                elif row["kind"] == "directory":
                    item.type = tarfile.DIRTYPE
                    tar.addfile(item)
                else:
                    item.type = tarfile.SYMTYPE; item.linkname = row["target"]
                    tar.addfile(item)
        expected = {"payload/" + row["path"]: row for row in rows}
        seen = set()
        with tarfile.open(partial, "r|gz") as tar:
            for member in tar:
                path = PurePosixPath(member.name)
                require(not path.is_absolute() and ".." not in path.parts and member.name not in seen,
                        "Unsafe or duplicate archive member")
                seen.add(member.name)
                if member.name == "manifest.json":
                    require(member.isfile() and tar.extractfile(member).read() == raw, "Manifest differs")
                    continue
                require(member.name in expected, "Unexpected archive member")
                row = expected[member.name]
                require(member.mode == row["mode"], "Archive mode differs")
                if row["kind"] == "file":
                    require(member.isfile() and member.size == row["bytes"], "Archive file kind or length differs")
                    digest = hashlib.sha256()
                    with tar.extractfile(member) as stream:
                        for block in iter(lambda: stream.read(1024 * 1024), b""):
                            digest.update(block)
                    require(digest.hexdigest() == row["sha256"], "Archive bytes differ")
                elif row["kind"] == "directory":
                    require(member.isdir(), "Archive directory differs")
                else:
                    require(member.issym() and member.linkname == row["target"], "Archive symlink differs")
        require(seen == set(expected) | {"manifest.json"}, "Archive inventory differs")
        require(tree_entries(output) == rows, "Output changed during archival")
        partial.replace(archive)
        result.update(status="PASS", original_run_status=observed.get("status"), archive=identity(archive),
                      manifest_sha256=hashlib.sha256(raw).hexdigest(), members=len(seen),
                      complete_hash_size_mode_and_link_readback=True)
        return result
    except BaseException as error:
        result["error"] = repr(error)
        raise
    finally:
        save(receipt_path, result)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    execute = sub.add_parser("run")
    execute.add_argument("--output", type=Path, required=True)
    execute.add_argument("--core-root", type=Path, required=True)
    execute.add_argument("--kernel-root", type=Path, required=True)
    execute.add_argument("--environment-dir", type=Path)
    retain = sub.add_parser("pack")
    retain.add_argument("--output", type=Path, required=True)
    retain.add_argument("--archive", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = run(args) if args.action == "run" else pack(args.output, args.archive)
        print(json.dumps(result, sort_keys=True), flush=True)
        return 0
    except (OSError, ValueError, RuntimeError, InterruptedError) as error:
        print("current102 CI: " + str(error), file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
