#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Publish immutable fault-controls runtime revisions after complete readback.

The explicit original101 baseline and its retained artifacts remain required.
Every cache hit invokes the candidate's complete verifier in a new process.
Failed attempts retain their evidence and never replace the selected revision.
This selector builds images; it grants no guest or default-profile credit.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Fault-controls cache requires Python assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bootstrap_hia_kernel as bootstrap
import ensure_disk_init_runtime as original_cache
from runtime103_qmp_binding import strict_json

BUILDER = ROOT / "tools/build_disk_init_fault_controls_runtime.py"
SCHEMA = "heptakernel.disk-init-fault-controls-build-cache.v1"
REPORT_SCHEMA = "heptakernel.disk-init-fault-controls-runtime.v1"
LINKS = {
    "report.json": "current/report.json",
    "kernel.elf": "current/guest.elf",
    "kernel-multiboot.elf": "current/guest32.elf",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def request(args):
    import build_disk_init_fault_controls_runtime as candidate
    baseline = candidate.configure(args.baseline_report)
    compiler = Path(args.compiler_dir).resolve(strict=True)
    return dict(
        schema=SCHEMA, repository=str(ROOT),
        baseline_report=identity(args.baseline_report),
        compiler_directory=str(compiler),
        compiler=identity(compiler / "compiler-rebuilt-2"),
        compiler_qualification=bootstrap.validate_compiler(compiler),
        builder=identity(BUILDER), wrapper=identity(__file__),
        cache_helpers=identity(original_cache.__file__),
        process_helpers=identity(ROOT / "tools/runtime_build_processes.py"),
        json_reader=identity(ROOT / "tools/runtime103_qmp_binding.py"),
        candidate_source_inputs=candidate.source_inputs(baseline),
    )


def require_report(path, baseline=None):
    path = Path(path).resolve(strict=True)
    report = strict_json(path.read_bytes())
    require(report["schema"] == REPORT_SCHEMA and report["status"] == "BUILT",
            "Expected a built fault-controls candidate")
    require(report["runtime_qualified"] is False and
            report["default_profile_changed"] is False and
            report["guest_executions"] == report["privileged_host_calls"] == 0 and
            report["full_linux_acceptance"] == "HOLD" and
            report["original101_verifier_completed"] is True and
            report["native_linked_object_count"] == 102,
            "Candidate scope differs")
    output = Path(report["output"]).resolve(strict=True)
    require(path == output / "report.json", "Candidate report lies outside its build output")
    if baseline is not None:
        require(report["baseline"]["report"] == baseline, "Candidate selected another original baseline")
    for key, filename in (("linked", "guest.elf"), ("image", "guest32.elf")):
        row = report["executable"][key]
        require(Path(row["path"]) == output / filename and identity(row["path"]) == row,
                "Stable image pathname or bytes differ: " + key)
    return report


def check_links(output):
    for name, target in LINKS.items():
        path = output / name
        if path.is_symlink():
            require(os.readlink(path) == target, "Managed image link changed: " + name)
        else:
            require(not path.exists(), "Refusing to replace an existing image file: " + name)


def expose(output):
    check_links(output)
    for name, target in LINKS.items():
        original_cache.stable_link(output / name, target)


def readback(report_path, directory):
    before = identity(report_path)
    status = original_cache.run_logged(
        [sys.executable, "-I", "-S", "-B", str(BUILDER), "--verify-report", str(report_path)],
        directory, "verify", timeout=1800,
    )
    if status:
        original_cache.report_failed_command(directory, "verify")
        return False
    require(identity(report_path) == before, "Saved candidate report changed during readback")
    return True


def ensure(args):
    selected_request = request(args)
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    lock_path = output / ".build.lock"
    require(not lock_path.is_symlink(), "Build lock must be a local regular file")
    with lock_path.open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        marker = output / "cache-format.json"
        require(not marker.is_symlink(), "Cache marker must be a local regular file")
        if marker.exists():
            require(strict_json(marker.read_bytes()) == dict(schema=SCHEMA),
                    "Cache belongs to another runtime profile")
        else:
            require(all(path.name == ".build.lock" for path in output.iterdir()),
                    "Output contains unmanaged files; select a new fault-controls cache")
            original_cache.write_json(marker, dict(schema=SCHEMA))
        check_links(output)
        revisions = output / "revisions"
        require(not revisions.is_symlink(), "Revisions must remain inside their cache")
        revisions.mkdir(exist_ok=True)
        current = output / "current"
        if current.exists() or current.is_symlink():
            require(current.is_symlink(), "Current revision must be a managed link")
            selected = current.resolve(strict=True)
            require(selected.name == "build" and selected.parent.parent == revisions.resolve(),
                    "Current revision lies outside the managed revision layout")
            report_path = selected / "report.json"
            prior_request = selected.parent / "request.json"
            if not args.force_rebuild and prior_request.is_file() and \
                    strict_json(prior_request.read_bytes()) == selected_request:
                attempt = output / "verification" / original_cache.unique_name()
                attempt.mkdir(parents=True)
                if readback(report_path, attempt):
                    require_report(report_path, selected_request["baseline_report"])
                    require(request(args) == selected_request, "Cache inputs changed during readback")
                    expose(output)
                    print(json.dumps(dict(status="VERIFIED", report=identity(report_path),
                                          guest_credit=0, default_profile_changed=False)), flush=True)
                    return report_path
        attempt = revisions / original_cache.unique_name()
        attempt.mkdir()
        original_cache.write_json(attempt / "request.json", selected_request)
        build = attempt / "build"
        status = original_cache.run_logged(
            [sys.executable, "-I", "-S", "-B", str(BUILDER),
             "--baseline-report", selected_request["baseline_report"]["path"],
             "--compiler-dir", selected_request["compiler_directory"], "--output", str(build)],
            attempt, "build", timeout=1800,
        )
        if status:
            original_cache.report_failed_command(attempt, "build")
            raise ValueError("Candidate build failed; retained attempt: " + str(attempt))
        report_path = build / "report.json"
        require_report(report_path, selected_request["baseline_report"])
        require(readback(report_path, attempt), "Candidate readback failed; retained attempt: " + str(attempt))
        require_report(report_path, selected_request["baseline_report"])
        require(request(args) == selected_request, "Cache inputs changed before publication")
        expose(output)
        original_cache.switch_symlink(current, str(build.relative_to(output)))
        print(json.dumps(dict(status="BUILT", report=identity(report_path),
                              guest_credit=0, default_profile_changed=False)), flush=True)
        return report_path


def verify_saved(path):
    path = Path(path).resolve(strict=True)
    before = identity(path)
    require_report(path)
    status = original_cache.run_saved_verifier(
        [sys.executable, "-I", "-S", "-B", str(BUILDER), "--verify-report", str(path)], timeout=1800)
    require(status == 0, "Saved candidate verifier failed with exit " + str(status))
    require(identity(path) == before, "Saved candidate report changed during verification")
    require_report(path)
    print(json.dumps(dict(status="VERIFIED", report=before, guest_credit=0,
                          default_profile_changed=False)), flush=True)
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--output", type=Path)
    selection.add_argument("--runtime-report", type=Path)
    parser.add_argument("--baseline-report", type=Path)
    parser.add_argument("--compiler-dir", type=Path)
    parser.add_argument("--force-rebuild", action="store_true")
    args = parser.parse_args(argv)
    if args.runtime_report:
        if args.baseline_report or args.compiler_dir or args.force_rebuild:
            parser.error("Saved selection accepts only --runtime-report")
    elif not args.baseline_report or not args.compiler_dir:
        parser.error("Building requires --baseline-report and --compiler-dir")
    try:
        if args.runtime_report:
            verify_saved(args.runtime_report)
        else:
            ensure(args)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print("fault-controls cache: " + str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
