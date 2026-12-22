#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build or reverify an immutable disk-init runtime revision or saved report.

The native builder owns compilation and byte-identity checks. This command
only serializes concurrent build requests and publishes a verified revision.
Older attempts, including failed builds and failed cache verification, remain
available. Explicit saved reports are verified without touching the cache.
No QEMU process or test-disk generator is started here.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from uuid import uuid4


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from runtime_build_processes import stop_process_group, wait_without_reaping

BUILDER = ROOT / "tools/build_disk_init_runtime.py"
SCHEMA = "heptakernel.disk-init-build-cache.v1"
COMPILER_ARGUMENTS = (
    "core_compiler",
    "kernel_compiler_dir",
    "views_compiler_dir",
    "subviews_compiler_dir",
    "disjoint_compiler_dir",
    "capture_compiler_dir",
    "user_frame_compiler_dir",
    "irq_compiler_dir",
    "vm_views_compiler_dir",
    "user_views_compiler_dir",
    "anoncall_compiler_dir",
    "bootcall_compiler_dir",
    "timercall_compiler_dir",
)


def unique_name() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:12]


def write_json(path: Path, value: object) -> None:
    temporary = path.with_name("." + path.name + "." + uuid4().hex)
    with temporary.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def switch_symlink(path: Path, target: str) -> None:
    temporary = path.with_name("." + path.name + "." + uuid4().hex)
    temporary.symlink_to(target)
    os.replace(temporary, path)


def stable_link(path: Path, target: str) -> None:
    if path.is_symlink():
        if os.readlink(path) != target:
            raise ValueError(f"managed link has an unexpected target: {path}")
    elif path.exists():
        raise ValueError(f"refusing to replace an existing non-link: {path}")
    else:
        switch_symlink(path, target)


def exposed_links(output: Path) -> None:
    stable_link(output / "report.json", "current/report.json")
    stable_link(output / "kernel-multiboot.elf", "current/guest32.elf")
    stable_link(output / "kernel.elf", "current/guest.elf")


def run_logged(command: list[str], directory: Path, stem: str,
               *, timeout: float = 1800) -> int:
    write_json(directory / (stem + ".command.json"), command)
    record = {}
    interrupted = None
    with (directory / (stem + ".stdout")).open("xb") as stdout, \
         (directory / (stem + ".stderr")).open("xb") as stderr:
        process = None
        try:
            process = subprocess.Popen(
                command, cwd=ROOT, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, start_new_session=True,
            )
            wait_without_reaping(process, timeout)
            # A completed leader can leave writers behind even on exit 0.
            # Stop its owned group while the unreaped PID still identifies it;
            # cleanup preserves the leader's already-established exit status.
            stop_process_group(process)
            status = process.wait()
        except subprocess.TimeoutExpired:
            record["process_group_termination_requested"] = stop_process_group(process)
            record["child_exit_code"] = process.returncode
            record["timeout_seconds"] = timeout
            status = 124
        except OSError as error:
            if process is not None:
                record["process_group_termination_requested"] = stop_process_group(process)
                record["child_exit_code"] = process.returncode
            stderr.write((str(error) + "\n").encode())
            status = 127
        except BaseException as error:
            record["process_group_termination_requested"] = stop_process_group(process)
            record["child_exit_code"] = process.returncode if process is not None else None
            record["interruption"] = repr(error)
            status = 130
            interrupted = error
    write_json(directory / (stem + ".status.json"), {"exit_code": status, **record})
    if interrupted is not None:
        raise interrupted
    return status



def report_failed_command(directory: Path, stem: str) -> None:
    """Expose retained native-builder diagnostics without changing build gates."""
    limit = 32768
    records = []
    for suffix in ("stderr", "stdout"):
        path = directory / (stem + "." + suffix)
        if not path.is_file():
            continue
        raw = path.read_bytes()
        records.append({
            "stream": suffix, "path": str(path), "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "tail_utf8": raw[-limit:].decode("utf-8", errors="replace"),
            "truncated": len(raw) > limit,
        })
    print(json.dumps({
        "schema": "heptakernel.disk-init-failed-command-diagnostic.v1",
        "directory": str(directory), "command": stem,
        "logs": records, "complete_logs_retained": True,
    }, sort_keys=True), file=sys.stderr, flush=True)


def resolve_arguments(args: argparse.Namespace) -> list[str]:
    result: list[str] = []
    for name in COMPILER_ARGUMENTS:
        value = getattr(args, name)
        if name == "core_compiler":
            found = shutil.which(value)
            if found is None:
                raise ValueError(f"native Core compiler was not found: {value}")
            path = Path(found).resolve()
        else:
            path = Path(value).resolve()
            if not path.is_dir():
                raise ValueError(f"compiler directory does not exist: {path}")
        result.extend(("--" + name.replace("_", "-"), str(path)))
    return result


def require_build_report(path: Path) -> None:
    report = json.loads(path.read_text())
    if report.get("status") != "BUILT" or report.get("runtime_qualified") is not False:
        raise ValueError("the builder must publish a BUILT, runtime-unqualified report")


def ensure(args: argparse.Namespace) -> Path:
    arguments = resolve_arguments(args)
    if not BUILDER.is_file():
        raise ValueError(f"native runtime builder is missing: {BUILDER}")
    request = {
        "schema": SCHEMA,
        "repository": str(ROOT),
        "compiler_arguments": arguments,
        "builder_sha256": hashlib.sha256(BUILDER.read_bytes()).hexdigest(),
        "wrapper_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "cleanup_sha256": hashlib.sha256(
            (ROOT / "tools/runtime_build_processes.py").read_bytes()).hexdigest(),
    }
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    with (output / ".build.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        marker = output / "cache-format.json"
        if marker.exists():
            if json.loads(marker.read_text()) != {"schema": SCHEMA}:
                raise ValueError(f"unrecognized build-cache format: {marker}")
        else:
            if any(p.name != ".build.lock" for p in output.iterdir()):
                raise ValueError(
                    f"output already contains an unmanaged build: {output}; "
                    "select a new DISK_INIT_RUNTIME_OUTPUT directory"
                )
            write_json(marker, {"schema": SCHEMA})
        revisions = output / "revisions"
        revisions.mkdir(exist_ok=True)
        current = output / "current"
        if current.exists() or current.is_symlink():
            if not current.is_symlink():
                raise ValueError(f"current revision must be a managed link: {current}")
            selected = current.resolve()
            if not selected.is_relative_to(revisions.resolve()):
                raise ValueError("selected revision lies outside this build cache")
            report_path = selected / "report.json"
            prior_request = selected.parent / "request.json"
            if not args.force_rebuild and prior_request.is_file() and \
                    json.loads(prior_request.read_text()) == request:
                attempt = output / "verification" / unique_name()
                attempt.mkdir(parents=True)
                status = run_logged(
                    [sys.executable, "-B", str(BUILDER), "--verify-only", str(report_path)],
                    attempt, "verify",
                )
                if status == 0:
                    require_build_report(report_path)
                    exposed_links(output)
                    print(f"Verified existing runtime: {report_path}", flush=True)
                    return report_path
                report_failed_command(attempt, "verify")
                print(f"Prior revision no longer verifies; evidence retained in {attempt}", flush=True)
        attempt = revisions / unique_name()
        attempt.mkdir()
        write_json(attempt / "request.json", request)
        build = attempt / "build"
        print(f"Building a new runtime revision: {build}", flush=True)
        status = run_logged(
            [sys.executable, "-B", str(BUILDER), *arguments, "--output", str(build)],
            attempt, "build",
        )
        if status != 0:
            report_failed_command(attempt, "build")
            raise ValueError(f"runtime build failed with exit {status}; evidence: {attempt}")
        report_path = build / "report.json"
        require_build_report(report_path)
        status = run_logged(
            [sys.executable, "-B", str(BUILDER), "--verify-only", str(report_path)],
            attempt, "verify",
        )
        if status != 0:
            report_failed_command(attempt, "verify")
            raise ValueError(f"new runtime failed independent readback with exit {status}; evidence: {attempt}")
        exposed_links(output)
        switch_symlink(current, str(build.relative_to(output)))
        print(f"Published verified runtime: {report_path}", flush=True)
        return report_path


def run_saved_verifier(command: list[str], *, timeout: float = 1800) -> int:
    """Run a read-only verifier with the same owned-group cleanup as a build."""
    process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL,
                               start_new_session=True)
    try:
        wait_without_reaping(process, timeout)
        stop_process_group(process)
        return process.wait()
    except BaseException:
        stop_process_group(process)
        raise


def verify_saved_report(path: Path) -> Path:
    if sys.flags.optimize or not __debug__:
        raise ValueError("Saved runtime verification requires Python assertions; disable -O and PYTHONOPTIMIZE")
    path = path.resolve()
    require_build_report(path)
    status = run_saved_verifier(
        [sys.executable, "-B", str(BUILDER), "--verify-only", str(path)],
        timeout=1800,
    )
    if status != 0:
        raise ValueError(f"saved runtime verification failed with exit {status}: {path}")
    require_build_report(path)
    print(f"Verified saved runtime: {path}", flush=True)
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in COMPILER_ARGUMENTS:
        parser.add_argument("--" + name.replace("_", "-"))
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--output")
    selection.add_argument("--runtime-report", type=Path)
    parser.add_argument("--force-rebuild", action="store_true")
    args = parser.parse_args()
    if args.runtime_report is not None:
        if args.force_rebuild or any(getattr(args, name) is not None for name in COMPILER_ARGUMENTS):
            parser.error("--runtime-report cannot be combined with --force-rebuild or compiler arguments")
    elif any(getattr(args, name) is None for name in COMPILER_ARGUMENTS):
        parser.error("building requires --output and all thirteen compiler arguments; saved reports use --runtime-report")
    try:
        if args.runtime_report is not None:
            verify_saved_report(args.runtime_report)
        else:
            ensure(args)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"disk-init build: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
