#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute original native campaigns, runtime107 composition, and its complete guest matrix."""
from __future__ import annotations
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import time
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Runtime107 CI requires Python assertions")
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-uname-runtime107-ci.v1"
SCHEMAS = {
    105: "heptakernel.disk-init-user-entry-runtime-build.v1",
    104: "heptakernel.disk-init-memory-commit-runtime-build.v1",
    103: "heptakernel.disk-init-paging-config-runtime-build.v1",
    102: "heptakernel.disk-init-anon-config-runtime-build.v1",
    101: "heptakernel.disk-init-runtime-build.v1",
}
BUILD_SCHEMA = "heptakernel.disk-init-uname-runtime107-build.v1"
GUEST_SCHEMA = "heptakernel.disk-init-uname-runtime107-qualification.v1"
FIXTURES = ("mke2fs", "debugfs", "e2fsck")
STACK_CAPACITIES = (65536, 16384, 262144, 262144)
BASE_STACKS = ("boot_stack_proof", "fault_stack_proof", "syscall_exit_stack_proof", "callback_finish_stack_proof")
NEW_STACKS = ("boot_stack_proof", "fault_stack_proof", "syscall_stack_proof", "callback_stack_proof")
GUEST_SCRIPT = "tools/run_disk_init_uname_runtime107_v1.py"
BUILD_SCRIPT = "tools/build_disk_init_uname_runtime107_v1.py"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def unique_pairs(rows):
    result = {}
    for key, value in rows:
        require(key not in result, "Duplicate JSON key: " + key)
        result[key] = value
    return result

def reject_constant(value):
    raise ValueError("Nonfinite JSON constant: " + value)

def finite_float(text):
    value = float(text)
    require(math.isfinite(value), "Nonfinite JSON number")
    return value

def read_json(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique_pairs,
                      parse_constant=reject_constant, parse_float=finite_float)

def save(path, value, *, new=False):
    with Path(path).open("x" if new else "w") as stream:
        stream.write(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")

def identity(path):
    path = Path(path).resolve(strict=True)
    before = path.stat()
    require(stat.S_ISREG(before.st_mode), "Not a regular input: " + str(path))
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    after = path.stat()
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns), "Input changed while hashing")
    return dict(path=str(path), bytes=before.st_size, sha256=digest)

def checked(row, *, within=None):
    require(type(row) is dict and set(row) in (
        {"path", "bytes", "sha256"}, {"path", "bytes", "sha256", "mode"}), "Invalid input receipt shape")
    require(type(row["path"]) is str and Path(row["path"]).is_absolute(), "Input path must be absolute")
    require(type(row["bytes"]) is int and row["bytes"] >= 0, "Invalid input size")
    require(type(row["sha256"]) is str and len(row["sha256"]) == 64 and
            all(c in "0123456789abcdef" for c in row["sha256"]), "Invalid input digest")
    path = Path(row["path"]).resolve(strict=True)
    require(str(path) == row["path"], "Input receipt was relocated")
    if within is not None:
        require(path.is_relative_to(Path(within).resolve(strict=True)), "Input escaped original checkpoint")
    require(identity(path) == {key: row[key] for key in ("path", "bytes", "sha256")}, "Input bytes changed: " + str(path))
    if "mode" in row:
        require(type(row["mode"]) is int and stat.S_IMODE(path.stat().st_mode) == row["mode"],
                "Input mode changed: " + str(path))
    return path

def safe_output(output, baseline_root, *, checkout=ROOT):
    raw = Path(output)
    require(not raw.is_symlink(), "Output is a symbolic link")
    output = raw.resolve()
    roots = (Path(checkout).resolve(strict=True), Path(baseline_root).resolve(strict=True))
    require(all(not output.is_relative_to(root) and not root.is_relative_to(output) for root in roots),
            "Output overlaps checkout or original checkpoint")
    require(not output.exists(), "Output must be fresh")
    return output

def stack_gates(report, count, names):
    result = {}
    for name, capacity in zip(names, STACK_CAPACITIES, strict=True):
        proof = report["proofs"][name]
        require(proof["status"] == "PASS" and type(proof["native_regions"]) is int and
                proof["native_regions"] == count, "Stack proof omitted native regions: " + name)
        require(type(proof["required_stack_bytes"]) is int and 0 <= proof["required_stack_bytes"] <= capacity and
                proof["configured_stack_bytes"] == capacity, "Stack capacity gate failed: " + name)
        result[name] = dict(status="PASS", native_regions=count, configured_stack_bytes=capacity,
                           required_stack_bytes=proof["required_stack_bytes"])
    return result

def check_originals(preflight):
    for row in preflight["pinned_inputs"].values():
        checked(row)

def preflight(baseline_root, *, checkout=ROOT):
    baseline_root = Path(baseline_root).resolve(strict=True)
    checkout = Path(checkout).resolve(strict=True)
    require(baseline_root.is_dir() and checkout.is_dir(), "Missing baseline or checkout")
    pinned = {}
    def pin(row, within=None):
        path = checked(row, within=within)
        if str(path) in pinned:
            previous = pinned[str(path)]
            require(all(previous[key] == row[key] for key in set(previous) & set(row)), "Conflicting input identity")
            pinned[str(path)] = dict(previous, **row)
        else:
            pinned[str(path)] = dict(row)
        return path
    def document(path):
        row = identity(path)
        pin(row, baseline_root)
        return read_json(path), row
    context, context_receipt = document(baseline_root / "context.json")
    entry, entry_receipt = document(baseline_root / "entry/report.json")
    require(entry["schema"] == "heptakernel.production-kernel-entry.v3" and
            entry["status"] == "BUILT" and entry["mode"] == "fresh" and entry["native_objects"] == 105,
            "Need the actual fresh runtime105 entry")
    require(entry["output"] == str(baseline_root / "entry"), "Original entry path changed")
    expected105 = baseline_root / "entry/runtime105/report.json"
    require(entry["composition_report"] == identity(expected105), "Entry does not identify the original runtime105")
    reports, receipts = {}, {}
    current = entry["composition_report"]
    for count in range(105, 100, -1):
        path = pin(current, baseline_root)
        report = read_json(path)
        require(report["schema"] == SCHEMAS[count] and report["status"] == "BUILT" and
                type(report["native_linked_object_count"]) is int and report["native_linked_object_count"] == count,
                "Invalid retained runtime lineage at " + str(count))
        require(report["output"] == str(path.parent), "Retained output was relocated")
        require(report["full_linux_acceptance"] == "HOLD" and report["runtime_qualified"] is False,
                "Retained build acceptance scope changed")
        if count >= 102:
            require(report["default_runtime_installed"] is False and
                    all(type(report[name]) is int and report[name] == 0 for name in
                        ("hia_compiler_invocations", "new_native_calls", "guest_executions")),
                    "Retained build claims execution or installation")
        for name in ("linked", "image"):
            pin(report["executable"][name], baseline_root)
        reports[count], receipts[str(count)] = report, current
        if count > 101:
            current = report["baseline_report"]
    original105, original101 = reports[105], reports[101]
    require(original105["tools"] == original101["tools"], "Retained host tool identities changed")
    require(set(original105["tools"]) == {"python", "cc", "ld", "nm", "objcopy", "objdump"},
            "Unexpected original host tool inventory")
    for count in (105, 101):
        for row in reports[count]["tools"].values():
            require(os.access(pin(row), os.X_OK), "Recorded host tool is not executable")
        for relative, row in reports[count]["source_inputs"].items():
            relative = Path(relative)
            require(not relative.is_absolute() and relative.parts and ".." not in relative.parts,
                    "Invalid source-relative path")
            require(identity(checkout / relative) == row, "Retained source differs from current checkout")
            pin(row, checkout)
    require(original105["tools"]["python"] == identity(sys.executable), "Original Python identity differs")

    old_paths, old_hashes = [], []
    for count in range(101, 106):
        inventory = reports[count]["native"] if count == 101 else reports[count]["inventory_extension"]
        paths, hashes = inventory["object_paths"], inventory["object_sha256"]
        require(len(paths) == len(set(paths)) == len(hashes) == count, "Incomplete retained native inventory")
        require(paths[:len(old_paths)] == old_paths and hashes[:len(old_hashes)] == old_hashes,
                "Retained native inventory prefix changed")
        for path, digest in zip(paths, hashes, strict=True):
            actual = identity(path)
            require(actual["sha256"] == digest, "Retained native object changed")
            pin(actual, baseline_root)
        old_paths, old_hashes = paths, hashes
    compilers = original101["native"]["compiler_identities"]
    require({"core", "user_views", "disjoint"} <= set(compilers),
            "Incomplete original compiler identities")
    for row in compilers.values():
        require(os.access(pin(row, baseline_root), os.X_OK), "Original compiler is not executable")
    require(all(Path(compilers[name]["path"]).name == "compiler-rebuilt-2" for name in ("user_views", "disjoint")),
            "Unexpected qualified compiler entrypoints")
    part = read_json(pin(original105["component_report"], baseline_root))
    require(part["status"] == "PASS" and part["build_report"] == original105["component_native_report"],
            "Original105 component reference differs")
    graph = read_json(pin(original105["component_native_report"], baseline_root))
    require(graph["variant"] == "production", "Original105 component is not production")
    for profile in ("core", "disjoint"):
        row = graph["compilers"][profile]
        pin(row, baseline_root)
        require(all(row[key] == compilers[profile][key] for key in ("bytes", "sha256")),
                "Original105 component compiler differs")
    gates = stack_gates(original105, 105, BASE_STACKS)
    fixtures = context["fixture_tools"]
    require(set(fixtures) == set(FIXTURES), "Incomplete original fixture tools")
    for name in FIXTURES:
        require(os.access(pin(fixtures[name]), os.X_OK), "Original fixture tool is not executable: " + name)
    qemu_root = baseline_root / "qemu"
    qemu_report, qemu_receipt = document(qemu_root / "report.json")
    require(qemu_report["schema"] == "heptakernel.hia-qualified-qemu-restoration.v1" and
            qemu_report["status"] == "RESTORED_QUALIFIED" and qemu_report["output"] == str(qemu_root),
            "Need the original qualified QEMU restoration")
    require(qemu_report["selected_files"] == 171 and qemu_report["selected_bytes"] == 86022181,
            "Qualified QEMU selection differs")
    qemu = qemu_root / "runtime/run-qemu"
    qemu_binary = qemu_root / "runtime/usr/bin/qemu-system-x86_64"
    for key, path in (("qemu", qemu), ("qemu_binary", qemu_binary)):
        require(qemu_report[key]["path"] == str(path), "Original QEMU path changed")
        require(os.access(pin(qemu_report[key], baseline_root), os.X_OK), "Original QEMU is not executable")
    assembler = shutil.which("as", path=os.defpath + ":/usr/sbin:/sbin")
    require(assembler is not None, "Assembler is missing")
    assembler_receipt = identity(assembler)
    pin(assembler_receipt)
    return dict(schema=SCHEMA + ".preflight", status="PREFLIGHT_PASS", baseline_root=str(baseline_root),
        checkout=str(checkout), context=context_receipt, entry=entry_receipt, retained_reports=receipts,
        baseline_report=receipts["105"], retained105_stack_gates=gates, tools=original105["tools"],
        assembler=assembler_receipt, compiler_identities=compilers, compiler_identity_count=len(compilers), fixture_tools=fixtures,
        user_views_compiler_directory=str(Path(compilers["user_views"]["path"]).parent),
        disjoint_compiler_directory=str(Path(compilers["disjoint"]["path"]).parent),
        core_compiler=compilers["core"]["path"], qemu=str(qemu), qemu_binary=str(qemu_binary),
        qemu_restoration=str(qemu_root), qemu_restoration_report=qemu_receipt,
        original_paths_preserved=True, original_reports_rewritten=False, runtime_qualified=False,
        full_linux_acceptance="HOLD", pinned_inputs=dict(sorted(pinned.items())))

def stage_environment(output, label, fixtures):
    result = dict(PATH=os.defpath + ":/usr/sbin:/sbin", LC_ALL="C", LANG="C",
                  TMPDIR=str(Path(output) / "temporary" / label))
    require(set(fixtures) == set(FIXTURES), "Missing fixture environment")
    for name in FIXTURES:
        result[name.upper()] = str(checked(fixtures[name]))
    return result

def group_members(process_group):
    require(type(process_group) is int and process_group > 0, "Invalid owned process group")
    try:
        os.killpg(process_group, 0)
    except ProcessLookupError:
        return []
    require(Path("/proc/self/stat").is_file(), "Linux process-group observation is unavailable")
    result = []
    for directory in Path("/proc").iterdir():
        if not directory.name.isdecimal():
            continue
        try:
            fields = (directory / "stat").read_text().rsplit(")", 1)[1].split()
        except (FileNotFoundError, ProcessLookupError):
            continue
        require(len(fields) >= 4, "Malformed Linux process status")
        if int(fields[2]) == process_group:
            result.append(dict(pid=int(directory.name), state=fields[0]))
    return sorted(result, key=lambda row: row["pid"])

def live_members(rows):
    return [row for row in rows if row["state"] not in ("Z", "X")]

def stop_process_group(process):
    before = group_members(process.pid)
    result = dict(schema="heptakernel.ci-process-group-cleanup.v1", process_group=process.pid,
                  status="RUNNING", members_before=before, members_after=[], signals_sent=[])
    for name, seconds in (("SIGTERM", 3), ("SIGKILL", 5)):
        members = group_members(process.pid)
        if not live_members(members):
            break
        try:
            os.killpg(process.pid, getattr(signal, name))
            result["signals_sent"].append(name)
        except ProcessLookupError:
            break
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            process.poll()
            members = group_members(process.pid)
            if not live_members(members):
                break
            time.sleep(0.05)
    process.poll()
    result["members_after"] = group_members(process.pid)
    result["status"] = "NO_LIVE_MEMBERS" if not live_members(result["members_after"]) else "LIVE_MEMBERS_REMAIN"
    return result

def check_process_cleanup(row, *, successful):
    cleanup = row["process_group_cleanup"]
    require(set(cleanup) == {"schema", "process_group", "status", "members_before",
                             "members_after", "signals_sent"}, "Cleanup journal fields changed")
    require(cleanup["schema"] == "heptakernel.ci-process-group-cleanup.v1" and
            type(row["pid"]) is int and row["pid"] > 0 and cleanup["process_group"] == row["pid"],
            "Cleanup belongs to a different process group")
    for key in ("members_before", "members_after"):
        rows = cleanup[key]
        require(type(rows) is list and all(type(member) is dict and set(member) == {"pid", "state"} and
                type(member["pid"]) is int and member["pid"] > 0 and type(member["state"]) is str and
                len(member["state"]) == 1 for member in rows), "Invalid process membership journal")
        pids = [member["pid"] for member in rows]
        require(pids == sorted(set(pids)), "Process memberships are duplicated or unordered")
    require(cleanup["signals_sent"] in ([], ["SIGTERM"], ["SIGTERM", "SIGKILL"]) and
            cleanup["status"] == "NO_LIVE_MEMBERS" and not live_members(cleanup["members_after"]),
            "Stage left a running process group")
    if successful:
        require(not live_members(cleanup["members_before"]) and not cleanup["signals_sent"],
                "Stage leader exited while background work was still running")
    return cleanup

def run_stage(output, specification, environment, journal, persist, *, cwd=ROOT):
    output, cwd = Path(output).resolve(), Path(cwd).resolve(strict=True)
    label, argv, timeout = specification["label"], specification["argv"], specification["timeout_seconds"]
    require(type(label) is str and label and all(c in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in label),
            "Invalid stage label")
    require(type(argv) is list and argv and all(type(arg) is str for arg in argv), "Invalid fixed argv")
    require(Path(argv[0]).is_absolute() and type(timeout) in (int, float) and 0 < timeout <= 86400,
            "Invalid executable or timeout")
    temporary = Path(environment["TMPDIR"])
    require(temporary == output / "temporary" / label, "Stage temporary directory escaped output")
    temporary.mkdir(parents=True, exist_ok=False)
    logs = output / "stages"
    logs.mkdir(exist_ok=True)
    stdout, stderr = logs / (label + ".stdout"), logs / (label + ".stderr")
    row = dict(label=label, status="RUNNING", argv=argv, cwd=str(cwd), environment=dict(environment),
               timeout_seconds=timeout, executable=identity(argv[0]), exit_code=None, timed_out=False,
               started_monotonic_ns=time.monotonic_ns())
    journal.append(row)
    save(logs / (label + ".started.json"), row, new=True)
    persist()
    process = None
    failure = None
    try:
        with stdout.open("xb") as out, stderr.open("xb") as err:
            process = subprocess.Popen(argv, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                                       stdout=out, stderr=err, start_new_session=True)
            row["pid"] = process.pid
            persist()
            try:
                row["exit_code"] = process.wait(timeout=timeout)
            except BaseException as error:
                row["timed_out"] = isinstance(error, subprocess.TimeoutExpired)
                raise
    except BaseException as error:
        failure = error
    finally:
        if process is not None:
            try:
                row["process_group_cleanup"] = stop_process_group(process)
                row["exit_code"] = process.returncode
                check_process_cleanup(row, successful=failure is None and row["exit_code"] == 0)
            except BaseException as error:
                row["cleanup_error"] = repr(error)
                if failure is None:
                    failure = error
        if failure is None:
            try:
                require(row["exit_code"] == 0, "Stage failed: " + label + " exit=" + str(row["exit_code"]))
                require(identity(argv[0]) == row["executable"], "Stage executable changed")
            except BaseException as error:
                failure = error
        row["status"] = "PASS" if failure is None else "FAIL"
        if failure is not None:
            row["error"] = repr(failure)
        row["finished_monotonic_ns"] = time.monotonic_ns()
        for name, path in (("stdout", stdout), ("stderr", stderr)):
            if path.is_file():
                row[name] = identity(path)
        save(logs / (label + ".result.json"), row, new=True)
        persist()
    if failure is not None:
        raise failure
    return row


def stage_plan(output, preflight, *, checkout=ROOT):
    output, checkout = Path(output).resolve(), Path(checkout).resolve(strict=True)
    python = preflight["tools"]["python"]["path"]
    def command(script, *arguments):
        return [python, "-I", "-S", "-B", str(checkout / script), *map(str, arguments)]
    caller = output / "caller/report.json"
    owner = output / "owner/report.json"
    built = output / "runtime107/report.json"
    rows = [
        ("sources", command(GUEST_SCRIPT, "--check-sources"), 300),
        ("caller", command("tests/disk_init_uname_frame_v1_build.py",
            "--user-views-compiler-dir", preflight["user_views_compiler_directory"],
            "--output", output / "caller"), 900),
        ("owner", command("tests/test_uname64_initial_v1_native.py",
            "--core-compiler", preflight["core_compiler"],
            "--disjoint-compiler-directory", preflight["disjoint_compiler_directory"],
            "--output", output / "owner"), 900),
        ("owner-bindings", command("tests/test_disk_init_uname_runtime107_v1.py",
            "--owner-report", owner, "-v"), 600),
        ("compose", command(BUILD_SCRIPT, "--baseline-report", preflight["baseline_report"]["path"],
            "--candidate-report", caller, "--owner-report", owner, "--output", output / "runtime107"), 14400),
        ("verify", command(BUILD_SCRIPT, "--verify-only", built), 14400),
        ("guests", command(GUEST_SCRIPT, "--build-report", built, "--qemu", preflight["qemu"],
            "--qemu-binary", preflight["qemu_binary"], "--qemu-restoration", preflight["qemu_restoration"],
            "--output", output / "guest"), 21600),
        ("aggregate", command(GUEST_SCRIPT, "--build-report", built, "--aggregate",
            "--execution", output / "guest/report.json", "--output", output / "aggregate"), 21600),
    ]
    return [dict(label=label, argv=argv, timeout_seconds=timeout) for label, argv, timeout in rows]

def native_counts(caller, owner, preflight):
    require(caller["schema"] == "heptakernel.disk-init-uname-frame-native-build.v1" and
            caller["status"] == "COMPILED" and caller["identical_native_compiles"] == 2,
            "Caller did not compile twice")
    require(caller["full_linux_acceptance"] == "HOLD" and caller["runtime_qualified"] is False and
            caller["actual_privileged_calls"] == caller["guest_executions"] == 0, "Caller scope changed")
    require(caller["compiler"] == preflight["compiler_identities"]["user_views"], "Caller compiler changed")
    require(len(caller["native"]["contract"]["records"]) == 21 and
            len(caller["native"]["contract"]["relocations"]) == 38, "Caller ABI or imports changed")
    require(owner["schema"] == "heptakernel.uname64-initial-native.v1" and owner["status"] == "PASS" and
            owner["full_linux_acceptance"] == "HOLD", "Owner campaign failed or changed scope")
    require(owner["build"]["compiler"] == preflight["compiler_identities"]["disjoint"] and
            owner["build"]["core"] == preflight["compiler_identities"]["core"], "Owner compilers changed")
    result = owner["result"]
    require(result["native_frame_calls"] == result["saved_replay_calls"] == 3746 and
            result["native_owner_calls"] == 7 and result["all_valid_offsets"] == 3707 and
            result["all_bytes_and_canaries_compared"] is True, "Native campaign is incomplete")
    checked(result["observations"])
    return dict(caller_identical_compiles=2, caller_abi_records=21, caller_relocations=38,
                native_frame_calls=3746, native_owner_calls=7, valid_offsets=3707,
                all_bytes_and_canaries_compared=True, saved_replay_calls=3746)

def composed_report(output, preflight):
    output = Path(output)
    built = read_json(output / "runtime107/report.json")
    require(built["schema"] == BUILD_SCHEMA and built["status"] == "BUILT" and
            built["native_linked_object_count"] == 107, "Runtime107 composition is incomplete")
    require(built["full_linux_acceptance"] == "HOLD" and all(built[name] is False for name in
            ("runtime_qualified", "guest_qualified", "default_runtime_integrated", "default_runtime_adopted",
             "unified_mixed_profile_gate_claimed")), "Composition scope changed")
    require(built["hia_compiler_invocations"] == built["new_native_calls"] == built["guest_executions"] == 0,
            "Composition claimed subject execution")
    for label, expected in (("baseline", preflight["baseline_report"]),
                            ("candidate", identity(output / "caller/report.json")),
                            ("owner", identity(output / "owner/report.json"))):
        require(built["inputs"][label] == expected, "Composition input differs: " + label)
        checked(expected)
    gates = stack_gates(built, 107, NEW_STACKS)
    for name in ("linked", "image", "observer", "linker"):
        checked(built["executable"][name], within=output / "runtime107")
    require(type(built["executable"]["image_frozen_monotonic_ns"]) is int and
            built["executable"]["image_frozen_monotonic_ns"] > 0, "Image has no completed freeze receipt")
    return built, gates
def execution_clock_gate(guest, built, preflight, output):
    output = Path(output)
    path = output / "guest/execution-clock.json"
    receipt = identity(path)
    require(receipt["bytes"] <= 1024 * 1024 and guest["execution_clock"] == receipt,
            "Execution clock is missing, relocated, or changed")
    require(guest["current_execution_clock_bound"] is True and
            guest["historical_timestamps_compared_across_clock_domains"] is False,
            "Guest compared historical clocks across hosts")
    record = read_json(path)
    require(set(record) == {"schema", "status", "clock_domain", "binding_started_monotonic_ns",
            "binding_completed_monotonic_ns", "subjects", "producer", "original_reports_rewritten",
            "historical_timestamps_compared_across_clock_domains", "new_guest_executions"} and
            record["schema"] == "heptakernel.runtime107-execution-clock.v1" and record["status"] == "BOUND",
            "Execution clock was not bound")
    require(record["original_reports_rewritten"] is False and
            record["historical_timestamps_compared_across_clock_domains"] is False and
            type(record["new_guest_executions"]) is int and record["new_guest_executions"] == 0,
            "Clock binding changed scope")
    start, end, frozen = (record["binding_started_monotonic_ns"],
                         record["binding_completed_monotonic_ns"], guest["all_inputs_frozen_monotonic_ns"])
    require(all(type(value) is int for value in (start, end, frozen)) and 0 < start < end < frozen,
            "Workloads were not frozen after image binding")
    domain = record["clock_domain"]
    require(type(domain) is dict and set(domain) == {"schema", "clock", "boot_id", "time_namespace",
            "time_namespace_offsets"} and domain["schema"] == record["schema"] + ".domain" and
            domain["clock"] == "CLOCK_MONOTONIC", "Invalid saved clock domain")
    boot = domain["boot_id"]
    require(type(boot) is str and list(map(len, boot.split("-"))) == [8, 4, 4, 4, 12] and
            all(character in "0123456789abcdef" for character in boot.replace("-", "")),
            "Invalid saved boot identity")
    namespace, offsets = domain["time_namespace"], domain["time_namespace_offsets"]
    require(type(namespace) is dict and set(namespace) == {"device", "inode"} and
            type(namespace["device"]) is int and namespace["device"] >= 0 and
            type(namespace["inode"]) is int and namespace["inode"] > 0, "Invalid saved time namespace")
    require(type(offsets) is dict and set(offsets) == {"monotonic", "boottime"} and
            all(type(value) is list and len(value) == 2 and all(type(number) is int for number in value) and
                0 <= value[1] < 1000000000 for value in offsets.values()), "Invalid saved namespace offsets")
    require(record["producer"] == dict(python=preflight["tools"]["python"],
            provider=identity(ROOT / "tools/disk_init_uname_runtime107_provider_v1.py")),
            "Clock was bound by another interpreter or provider")
    original = read_json(checked(preflight["baseline_report"]))
    require(type(record["subjects"]) is dict and set(record["subjects"]) == {"runtime107", "unconnected105"},
            "Execution clock omitted one of the original images")
    for role, count, key, filename, report_receipt, source in (
        ("runtime107", 107, "provider_view", "provider-view.json",
         identity(output / "runtime107/report.json"), built),
        ("unconnected105", 105, "unconnected_provider_view", "unconnected-provider-view.json",
         preflight["baseline_report"], original)):
        view_path = output / "guest" / filename
        require(guest[key] == identity(view_path), "Clock provider view changed")
        view = read_json(checked(guest[key]))
        require(view.pop("execution_clock") == dict(receipt=receipt, record=record),
                "Provider view uses a different clock receipt")
        history = source["executable"]["image_frozen_monotonic_ns"]
        require(type(history) is int and history > 0 and
                type(view["native_linked_object_count"]) is int and view["native_linked_object_count"] == count and
                view["source_report"] == report_receipt and view["executable"]["image"] == source["executable"]["image"] and
                view["executable"]["linked"] == source["executable"]["linked"] and
                view["image_frozen_monotonic_ns"] == history, "Clock subject changed the original image or history")
        expected = dict(provider_schema=view["schema"], native_linked_object_count=count,
            source_report=report_receipt, runtime_image=source["executable"]["image"],
            linked_image=source["executable"]["linked"], historical_image_frozen_monotonic_ns=history,
            complete_provider_view_sha256=hashlib.sha256(json.dumps(
                view, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest())
        require(record["subjects"][role] == expected, "Execution clock is not bound to the complete original view")
    require(identity(path) == receipt, "Execution clock changed while reading")
    return receipt


def guest_counts(guest, built, preflight, output):
    output = Path(output)
    require(guest["schema"] == GUEST_SCHEMA and guest["status"] == "PASS", "Guest campaign failed")
    require(guest["development_filtered"] is False and guest["full_linux_acceptance"] == "HOLD",
            "A smoke or wider Linux claim is not qualification")
    require(all(guest[name] is True for name in
            ("runtime_qualified", "complete_production_matrix_qualified", "bounded_owned_uname_qualified",
             "all_captured_cases_semantically_replayed", "new_provider_preflight_and_final_readback")),
            "Guest qualification gate is incomplete")
    for key, count in (("new_guest_executions", 30), ("retained_case_count", 24),
                       ("positive_and_retained_boots", 28), ("separate_original_bridge_controls", 2)):
        require(type(guest[key]) is int and guest[key] == count, "Incorrect guest count: " + key)
    require(len(guest["uname_results"]) == 4 and len(guest["unconnected_controls"]) == 2,
            "Owned uname or unconnected controls are incomplete")
    require(guest["newly_executed_hia_compilers"] == guest["privileged_host_executions"] == 0,
            "Guest qualification claimed host compilation or privileged calls")
    for key in ("default_runtime_installed", "old_guest_credit_transferred",
                "original_validator_functions_replaced", "original_module_globals_modified",
                "guest_memory_or_registers_modified", "live_guest_mutation"):
        require(guest[key] is False, "Guest scope changed: " + key)
    build_receipt = identity(output / "runtime107/report.json")
    require(guest["build_report"] == build_receipt and guest["runtime_image"] == built["executable"]["image"],
            "Guest executed a different runtime107")
    original105 = read_json(checked(preflight["baseline_report"]))
    require(guest["unconnected_report"] == preflight["baseline_report"] and
            guest["unconnected_image"] == original105["executable"]["image"] and
            guest["unconnected_image"] != guest["runtime_image"], "Control did not use the original runtime105")
    retained = guest["retained_execution"]
    require(retained["report"] == identity(output / "guest/retained/report.json"), "Retained report escaped execution")
    recorded = read_json(checked(retained["report"]))
    require(recorded["schema"] == "heptakernel.disk-init-uname-runtime107-retained-qualification.v1" and
            recorded["status"] == "PASS" and recorded["new_guest_executions"] == 24 and
            len(recorded["results"]) == recorded["counts"]["boots"] == 24 and
            retained["complete_24_case_matrix"] is True, "Retained matrix is incomplete")
    for row in guest["uname_results"]:
        require(row["status"] == row["observations"]["status"] == "PASS" and
                row["runtime_image"] == guest["runtime_image"] and row["build_report"] == build_receipt,
                "Owned uname result is not bound to runtime107")
    for row in guest["unconnected_controls"]:
        require(row["status"] == row["observations"]["status"] == "DETECTED" and
                row["observations"]["positive_qualification_credit"] is False and
                row["runtime_image"] == guest["unconnected_image"], "Unconnected control gained positive credit")
    execution_clock_gate(guest, built, preflight, output)
    return dict(retained_cases=24, uname_cases=4, negative_controls=2, new_guest_executions=30)

def aggregate_counts(aggregate, guest, built, preflight, output):
    output = Path(output)
    require(aggregate["schema"] == GUEST_SCHEMA + ".aggregate" and aggregate["status"] == "PASS",
            "Independent aggregate failed")
    require(aggregate["full_linux_acceptance"] == "HOLD" and aggregate["default_runtime_installed"] is False,
            "Aggregate scope changed")
    require(all(aggregate[name] is True for name in
            ("runtime_qualified", "complete_production_matrix_qualified", "bounded_owned_uname_qualified",
             "original_observer_functions_unchanged", "every_captured_case_semantically_replayed")),
            "Independent semantic replay is incomplete")
    expected = dict(new_guest_executions=0, new_native_subject_calls=0, new_hia_compiler_invocations=0,
                    recorded_guest_executions=30, retained_cases=24, uname_cases=4, negative_controls=2,
                    positive_and_retained_boots=28, native_linked_object_count=107)
    for key, value in expected.items():
        require(type(aggregate[key]) is int and aggregate[key] == value, "Aggregate count changed: " + key)
    require(aggregate["execution"] == identity(output / "guest/report.json") and
            aggregate["build_report"] == identity(output / "runtime107/report.json") and
            aggregate["runtime_image"] == built["executable"]["image"] and
            aggregate["unconnected_report"] == preflight["baseline_report"] and
            aggregate["unconnected_image"] == guest["unconnected_image"], "Aggregate input identity differs")
    require(aggregate["saved_execution_clock_reused"] is True and
            aggregate["execution_clock"] == execution_clock_gate(guest, built, preflight, output),
            "Aggregate regenerated or replaced the execution clock")
    return expected

def check_stage(specification, row, output, preflight):
    output = Path(output)
    label = specification["label"]
    require(row["status"] == "PASS" and row["exit_code"] == 0 and row["timed_out"] is False,
            "A failed stage cannot be validated")
    check_process_cleanup(row, successful=True)
    checked(row["stdout"]); checked(row["stderr"])
    if label == "sources":
        result = read_json(row["stdout"]["path"])
        require(result["schema"] ==
                "heptakernel.disk-init-uname-runtime107-retained-qualification.v1.source-binding" and
                result["status"] == "SOURCE_CHECK_PASS", "Source derivation did not pass")
        require(result["exact_case_counts"] == dict(runtime=12, anon=4, mprotect=4, usercopy=4) and
                result["compiler_invocations"] == result["native_subject_calls"] == result["guest_boots"] == 0,
                "Source check changed scope")
        return dict(source_check=identity(row["stdout"]["path"]))
    if label == "caller":
        caller = read_json(output / "caller/report.json")
        require(caller["schema"] == "heptakernel.disk-init-uname-frame-native-build.v1" and
                caller["status"] == "COMPILED" and caller["identical_native_compiles"] == 2 and
                caller["compiler"] == preflight["compiler_identities"]["user_views"], "Caller build is incomplete")
        return dict(caller_report=identity(output / "caller/report.json"))
    if label == "owner":
        counts = native_counts(read_json(output / "caller/report.json"),
                               read_json(output / "owner/report.json"), preflight)
        return dict(owner_report=identity(output / "owner/report.json"), native_campaign=counts)
    if label == "owner-bindings":
        raw = Path(row["stderr"]["path"]).read_bytes()
        require(b"Ran 8 tests in " in raw and raw.rstrip().endswith(b"OK") and b"skipped" not in raw.lower(),
                "Real owner binding checks were skipped or incomplete")
        return dict(real_owner_binding_tests=8, skipped_tests=0, evidence=identity(row["stderr"]["path"]))
    if label in ("compose", "verify"):
        built, gates = composed_report(output, preflight)
        summary = read_json(row["stdout"]["path"])
        require(summary["schema"] == BUILD_SCHEMA and summary["status"] == "BUILT" and
                summary["native_linked_object_count"] == 107 and summary["hia_compiler_invocations"] == 0 and
                summary["guest_executions"] == 0, "Composition command returned the wrong report")
        return dict(build_report=identity(output / "runtime107/report.json"), stack_gates=gates)
    built, _ = composed_report(output, preflight)
    guest = read_json(output / "guest/report.json")
    counts = guest_counts(guest, built, preflight, output)
    if label == "guests":
        return dict(guest_report=identity(output / "guest/report.json"), counts=counts)
    require(label == "aggregate", "Unknown fixed stage")
    aggregate = read_json(output / "aggregate/report.json")
    aggregate_result = aggregate_counts(aggregate, guest, built, preflight, output)
    return dict(aggregate_report=identity(output / "aggregate/report.json"), counts=aggregate_result)

def verify_stages(report, output, preflight):
    output = Path(output)
    plan = stage_plan(output, preflight)
    require(report["plan"] == plan and len(report["stages"]) == len(plan) == 8, "CI stage plan changed")
    require(set(report["stage_checks"]) == {specification["label"] for specification in plan}, "A stage was omitted")
    for row, specification in zip(report["stages"], plan, strict=True):
        label = specification["label"]
        require(all(row[key] == specification[key] for key in ("label", "argv", "timeout_seconds")),
                "Stage command changed")
        require(row["cwd"] == str(ROOT) and row["environment"] == stage_environment(output, label, preflight["fixture_tools"]),
                "Stage execution environment changed")
        require(row["status"] == "PASS" and type(row["exit_code"]) is int and row["exit_code"] == 0 and
                row["timed_out"] is False and row["finished_monotonic_ns"] > row["started_monotonic_ns"],
                "Stage did not finish successfully")
        check_process_cleanup(row, successful=True)
        require(read_json(output / "stages" / (label + ".result.json")) == row, "Stage result journal changed")
        for stream in ("stdout", "stderr"):
            require(row[stream]["path"] == str(output / "stages" / (label + "." + stream)), "Stage stream escaped output")
            checked(row[stream])
        saved = read_json(checked(report["stage_checks"][label], within=output))
        require(saved["status"] == "PASS" and saved["label"] == label and
                saved["result"] == check_stage(specification, row, output, preflight), "Stage result changed")

def run_pipeline(output, prepared, report, persist):
    output = Path(output)
    plan = stage_plan(output, prepared)
    source_paths = {Path(__file__).resolve()} | {Path(row["argv"][4]).resolve() for row in plan}
    report["source_inputs"] = {str(path): identity(path) for path in sorted(source_paths)}
    report["plan"] = plan
    report["stages"] = []
    report["stage_checks"] = {}
    persist()
    for specification in plan:
        label = specification["label"]
        report.update(phase="checking-original-inputs", active_stage=label)
        persist()
        check_originals(prepared)
        for row in report["source_inputs"].values():
            checked(row)
        environment = stage_environment(output, label, prepared["fixture_tools"])
        report["phase"] = "executing"
        persist()
        row = run_stage(output, specification, environment, report["stages"], persist)
        report["phase"] = "validating-stage-result"
        persist()
        check = dict(label=label, status="FAIL")
        check_path = output / "stages" / (label + ".check.json")
        try:
            check["result"] = check_stage(specification, row, output, prepared)
            check_originals(prepared)
            for receipt in report["source_inputs"].values():
                checked(receipt)
            check["status"] = "PASS"
        except BaseException as error:
            check["error"] = repr(error)
            raise
        finally:
            save(check_path, check, new=True)
            report["stage_checks"][label] = identity(check_path)
            persist()
    report.update(phase="independent-ci-readback", active_stage=None)
    persist()
    verify_stages(report, output, prepared)
    check_originals(prepared)
    for row in report["source_inputs"].values():
        checked(row)

def execute(baseline_root, output):
    baseline_root = Path(baseline_root).resolve(strict=True)
    output = safe_output(output, baseline_root)
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    report = dict(schema=SCHEMA, status="RUNNING", output=str(output), baseline_root=str(baseline_root),
        phase="preflight", active_stage=None, target_native_objects=107,
        runtime_qualified=False, complete_production_matrix_qualified=False,
        bounded_owned_uname_qualified=False, default_runtime_installed=False,
        original_reports_rewritten=False, new_runtime105_builds=0, full_linux_acceptance="HOLD",
        started_monotonic_ns=time.monotonic_ns())
    save(output / "request.json", dict(baseline_root=str(baseline_root), output=str(output),
         checkout=str(ROOT), python=identity(sys.executable), driver=identity(__file__)), new=True)
    sequence = 0
    def persist():
        nonlocal sequence
        save(output / "report.json", report)
        with (output / "progress.jsonl").open("a") as stream:
            stream.write(json.dumps(dict(sequence=sequence, monotonic_ns=time.monotonic_ns(),
                status=report["status"], phase=report["phase"], active_stage=report["active_stage"],
                stages=[dict(label=row["label"], status=row["status"]) for row in report.get("stages", [])]),
                sort_keys=True, allow_nan=False) + "\n")
        sequence += 1
    persist()
    previous_term = signal.getsignal(signal.SIGTERM)
    def interrupted(signum, frame):
        raise InterruptedError("CI received signal " + str(signum))
    signal.signal(signal.SIGTERM, interrupted)

    try:
        prepared = preflight(baseline_root)
        save(output / "preflight.json", prepared, new=True)
        report["preflight"] = identity(output / "preflight.json")
        report["baseline_report"] = prepared["baseline_report"]
        run_pipeline(output, prepared, report, persist)
        require(read_json(checked(report["preflight"])) == prepared, "Preflight record changed")
        built, gates = composed_report(output, prepared)
        guest = read_json(output / "guest/report.json")
        aggregate = read_json(output / "aggregate/report.json")
        guest_result = guest_counts(guest, built, prepared, output)
        aggregate_result = aggregate_counts(aggregate, guest, built, prepared, output)
        campaign = native_counts(read_json(output / "caller/report.json"),
                                 read_json(output / "owner/report.json"), prepared)
        report.update(status="PASS", phase="complete", active_stage=None, native_linked_object_count=107,
            runtime_qualified=True, complete_production_matrix_qualified=True, bounded_owned_uname_qualified=True,
            new_guest_executions=30, aggregate_new_guest_executions=0, native_campaign=campaign,
            runtime107_stack_gates=gates, guest_counts=guest_result, aggregate_counts=aggregate_result,
            build_report=identity(output / "runtime107/report.json"),
            guest_report=identity(output / "guest/report.json"), aggregate_report=identity(output / "aggregate/report.json"),
            original_inputs_reread_after_all_stages=True, all_stage_journals_and_results_reread=True,
            qualified_scope="runtime107 retained24 and owned uname4 with separate original105 controls2")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), failed_phase=report["phase"],
            failed_stage=report["active_stage"], runtime_qualified=False,
            complete_production_matrix_qualified=False, bounded_owned_uname_qualified=False)
        trace = output / "failure.traceback"
        trace.write_text(traceback.format_exc())
        report["failure_traceback"] = identity(trace)
        traceback.print_exc()
    finally:
        signal.signal(signal.SIGTERM, previous_term)
        report["finished_monotonic_ns"] = time.monotonic_ns()
        persist()
        report["progress_log"] = identity(output / "progress.jsonl")
        save(output / "report.json", report)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = execute(args.baseline_root, args.output)
    print(json.dumps({name: report[name] for name in
        ("schema", "status", "output", "runtime_qualified", "complete_production_matrix_qualified",
         "bounded_owned_uname_qualified", "full_linux_acceptance")}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
