#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the runtime108 consumer staging against the original 105 source report."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time

SOURCE = Path("/__w/HeptaKernel/HeptaKernel")
ORIGINAL = Path("/__w/_temp/production-kernel-entry-v3-52919358826-1/entry/runtime105/report.json")
PROVIDER = "tools/disk_init_user_entry_runtime_provider_v1.py"
DATASET_SHA256 = "ad29c8b8b712594e79ba23f70e7ac4ded98c70be7b7bec2b6b667adb348e45ad"
BASELINE_SHA256 = "f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47"


def identity(path):
    assert path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1
    raw = path.read_bytes()
    return dict(bytes=len(raw), mode=stat.S_IMODE(path.stat().st_mode),
                sha256=hashlib.sha256(raw).hexdigest())


def save(path, raw, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
        os.fchmod(stream.fileno(), mode)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--source-originals", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and __debug__
    candidate = args.candidate.resolve(strict=True)
    output = args.output.absolute()
    assert output == output.resolve(strict=True) and not any(output.iterdir())
    assert SOURCE == SOURCE.resolve(strict=True) and not any(SOURCE.iterdir())
    baseline_identity = identity(ORIGINAL)
    assert baseline_identity["bytes"] == 6907194 and baseline_identity["sha256"] == BASELINE_SHA256
    baseline = json.loads(ORIGINAL.read_bytes())
    assert len(baseline["source_inputs"]) == 617 and baseline["status"] == "BUILT"
    dataset_identity = identity(args.source_originals)
    assert dataset_identity["bytes"] == 309529 and dataset_identity["sha256"] == DATASET_SHA256
    originals = json.loads(args.source_originals.read_bytes())
    manifest = json.loads((candidate / "compatibility/disk-init-getrusage-nochild-v1-consumers.json").read_bytes())
    assert set(originals["original_files"]) == set(manifest["consumers"])
    assert len(manifest["consumers"]) == 17
    save(output / "read-inputs/runtime105/report.json", ORIGINAL.read_bytes(), baseline_identity["mode"])
    save(output / "read-inputs/original-consumer-files.json", args.source_originals.read_bytes(), dataset_identity["mode"])
    for name, row in baseline["source_inputs"].items():
        saved = ORIGINAL.parent / "inputs" / name
        actual = identity(saved)
        assert {key: actual[key] for key in ("bytes", "sha256")} == {key: row[key] for key in ("bytes", "sha256")}, name
        assert actual["mode"] == 0o644, name
        raw = saved.read_bytes()
        save(SOURCE / name, raw, actual["mode"])
        save(output / "read-inputs/runtime105/inputs" / name, raw, actual["mode"])
    for name, text in originals["original_files"].items():
        raw = text.encode()
        save(SOURCE / name, raw)
        assert identity(SOURCE / name) == manifest["consumers"][name]["original_checkout"]

    base_helper = candidate / "tools/stage_disk_init_getrusage_nochild_sources_v1.py"
    helper = candidate / "tools/stage_disk_init_getrusage_nochild_consumers_v1.py"
    base_report = output / "base-overlay/report.json"
    fixed_report = output / "consumer-overlay/report.json"
    environment = dict(PATH="/usr/local/bin:/usr/bin:/bin", LANG="C.UTF-8", LC_ALL="C.UTF-8",
                       PYTHONDONTWRITEBYTECODE="1")
    commands = []

    def call(label, script, arguments, success):
        argv = [sys.executable, "-I", "-S", "-B", str(script), *map(str, arguments)]
        work = output / "commands" / label
        work.mkdir(parents=True)
        started = time.time_ns()
        before = time.monotonic()
        child = subprocess.Popen(argv, cwd=SOURCE, env=environment, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE)
        stdout, stderr = child.communicate(timeout=300)
        record = dict(label=label, argv=argv, cwd=str(SOURCE), environment=environment,
                      pid=child.pid, started_ns=started, ended_ns=time.time_ns(),
                      duration_seconds=time.monotonic()-before, returncode=child.returncode,
                      expected_success=success)
        save(work / "stdout.log", stdout)
        save(work / "stderr.log", stderr)
        record["stdout"] = identity(work / "stdout.log")
        record["stderr"] = identity(work / "stderr.log")
        save(work / "record.json", (json.dumps(record, indent=2)+"\n").encode())
        commands.append(record)
        assert (child.returncode == 0) == success, (label, child.returncode, stderr.decode())
        return json.loads(stdout) if success else None

    def stage(label, path, supplied_candidate=candidate, success=True):
        return call(label, helper, ["--candidate", supplied_candidate,
                    "--overlay-report", base_report, "--output", path], success)

    def snapshot():
        return {str(path.relative_to(SOURCE)): identity(path)
                for path in sorted(SOURCE.rglob("*")) if path.is_file()}

    call("01-base-overlay", base_helper, ["--candidate", candidate, "--baseline-report", ORIGINAL,
         "--output", output / "base-overlay"], True)
    base_identity = identity(base_report)
    result = stage("02-complete-consumers", output / "consumer-overlay")
    assert result["consumer_count"] == 17
    expected_changed = sum(pair["original_checkout"] != pair["qualified"]
                           for pair in manifest["consumers"].values())
    assert result["changed_consumers"] == expected_changed
    call("03-saved-verification", helper, ["--verify-only", fixed_report], True)
    stable = snapshot()
    target = SOURCE / PROVIDER
    qualified = target.read_bytes()

    target.write_bytes(qualified+b"\n")
    try:
        call("04-refuse-changed-installed-provider", helper, ["--verify-only", fixed_report], False)
    finally:
        target.write_bytes(qualified)
    assert snapshot() == stable

    bad_candidate = output / "bad-candidate"
    shutil.copytree(candidate, bad_candidate)
    (bad_candidate / PROVIDER).write_bytes(qualified+b"\n")
    refused = output / "refused-candidate"
    stage("05-refuse-changed-candidate", refused, bad_candidate, False)
    assert not refused.exists() and snapshot() == stable

    target.write_bytes(qualified+b"\n")
    changed = snapshot()
    refused = output / "refused-preimage"
    try:
        stage("06-refuse-unknown-preimage", refused, success=False)
        assert not refused.exists() and snapshot() == changed
    finally:
        target.write_bytes(qualified)
    assert snapshot() == stable

    protected = SOURCE / sorted(baseline["source_inputs"])[0]
    saved = protected.read_bytes()
    protected.write_bytes(saved+b"\n")
    changed = snapshot()
    refused = output / "refused-original"
    try:
        stage("07-refuse-changed-original-source", refused, success=False)
        assert not refused.exists() and snapshot() == changed
    finally:
        protected.write_bytes(saved)
    assert snapshot() == stable

    base = json.loads(base_report.read_bytes())
    protected = SOURCE / sorted(base["installed"])[0]
    saved = protected.read_bytes()
    protected.write_bytes(saved+b"\n")
    changed = snapshot()
    refused = output / "refused-base-overlay"
    try:
        stage("08-refuse-changed-base-overlay", refused, success=False)
        assert not refused.exists() and snapshot() == changed
    finally:
        protected.write_bytes(saved)
    assert snapshot() == stable

    repeated = stage("09-already-qualified-consumers", output / "already-qualified")
    assert repeated["changed_consumers"] == 0 and snapshot() == stable
    assert identity(ORIGINAL) == baseline_identity and identity(base_report) == base_identity
    result = dict(schema="heptakernel.getrusage-runtime108-consumer-staging-tests.v1",
                  status="PASS", producer=identity(Path(__file__).resolve()),
                  original_report=baseline_identity, source_originals=dataset_identity,
                  actual_cli_commands=len(commands), successful_commands=4,
                  expected_refusals=5, consumer_count=17, changed_consumers=expected_changed,
                  original_source_count=617, base_overlay_count=82,
                  original_report_unchanged=True, original_sources_unchanged=True,
                  base_overlay_unchanged=True, commands=commands,
                  final_source_snapshot=stable, new_hia_compiler_invocations=0,
                  new_native_subject_calls=0, new_guest_executions=0,
                  runtime_qualified=False, full_linux_acceptance="HOLD")
    save(output / "report.json", (json.dumps(result, indent=2)+"\n").encode())
    print(json.dumps({key: result[key] for key in (
        "status", "actual_cli_commands", "successful_commands", "expected_refusals",
        "consumer_count", "changed_consumers", "original_source_count", "base_overlay_count",
        "original_report_unchanged", "new_hia_compiler_invocations", "new_native_subject_calls",
        "new_guest_executions", "runtime_qualified", "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
