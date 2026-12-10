#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive the completed legacy common-entry host regression, without edits."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tarfile

OUTPUT = Path(__file__).resolve().parent
ROOT = OUTPUT.parents[1]
BLOCK = 1 << 20
PART_BYTES = 4 << 20
EXPECTED_REPORT = "6c3dc2eb44028cd3dcbe8b8046b396495bccbe2a79a7cbead5ca95371c3cbcea"


def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def identity(path):
    path = Path(path)
    digest, size = hashlib.sha256(), 0
    with path.open("rb") as stream:
        while block := stream.read(BLOCK):
            digest.update(block)
            size += len(block)
    return dict(bytes=size, sha256=digest.hexdigest(),
                mode=oct(stat.S_IMODE(path.stat().st_mode)))


def retain_parts(source, name):
    original = identity(source)
    parts = []
    with source.open("rb") as stream:
        while block := stream.read(PART_BYTES):
            suffix = "" if original["bytes"] <= PART_BYTES else f".part-{len(parts):03d}"
            path = OUTPUT / (name + suffix)
            with path.open("xb") as retained:
                retained.write(block)
            observed = identity(path)
            assert (observed["bytes"], observed["sha256"]) == (
                len(block), hashlib.sha256(block).hexdigest())
            parts.append(dict(path=path.name, bytes=observed["bytes"], sha256=observed["sha256"]))
    digest, size = hashlib.sha256(), 0
    for part in parts:
        with (OUTPUT / part["path"]).open("rb") as stream:
            while block := stream.read(BLOCK):
                digest.update(block)
                size += len(block)
    assert (size, digest.hexdigest()) == (original["bytes"], original["sha256"])
    return dict(path=name, bytes=size, sha256=digest.hexdigest(), parts=parts,
                exact_part_concatenation_checked=True)


def pack_tar(files, work, name, manifest):
    destination = work / name
    with tarfile.open(destination, "w:xz", preset=6) as archive:
        for member, path in sorted(files.items()):
            assert path.is_file() and not path.is_symlink(), path
            row = identity(path)
            assert int(row["mode"], 8) & ~0o777 == 0
            manifest[member] = dict(row, retained_in=name, original_path=str(path.resolve()))
            item = tarfile.TarInfo(member)
            item.size, item.mode, item.mtime = row["bytes"], int(row["mode"], 8), 0
            with path.open("rb") as stream:
                archive.addfile(item, stream)
    seen = set()
    with tarfile.open(destination, "r:xz") as archive:
        for item in archive:
            assert item.isfile() and item.name in files and item.name not in seen
            digest, size = hashlib.sha256(), 0
            with archive.extractfile(item) as stream:
                while block := stream.read(BLOCK):
                    size += len(block)
                    digest.update(block)
            row = manifest[item.name]
            assert (size, digest.hexdigest(), item.mode) == (
                row["bytes"], row["sha256"], int(row["mode"], 8)), item.name
            assert identity(files[item.name]) == {key: row[key] for key in ("bytes", "sha256", "mode")}
            seen.add(item.name)
    assert seen == set(files)
    result = retain_parts(destination, name)
    result.update(files=len(files), original_bytes=sum(manifest[name]["bytes"] for name in files),
                  every_member_reopened_and_hash_checked=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign", type=Path, required=True)
    parser.add_argument("--launch-log", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    campaign, work = args.campaign.resolve(), args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=False)
    report_path = campaign / "report.json"
    assert identity(report_path)["sha256"] == EXPECTED_REPORT
    report = json.loads(report_path.read_bytes())
    assert report["status"] == "PASS"
    counts = dict(directed=report["directed"]["calls"],
                  persistent_interleaved=report["interleaved"]["calls"],
                  real_linux=report["linux"]["calls"],
                  linux_verification_syscalls=report["linux"]["verification_syscalls"],
                  exact_start_end_guards=report["guards"]["exact_start_end_calls"],
                  inaccessible_shape_guards=report["guards"]["inaccessible_shape_calls"],
                  unsupported_inaccessible_roots=report["guards"]["unsupported_inaccessible_arena_state_calls"],
                  compiled_normal_return_controls=report["controls"]["compiled_normal_return_controls"],
                  invalid_loan_compile_controls=report["controls"]["compile_error_controls"],
                  host_supervisor_controls=report["host_supervisor_controls"]["real_fork_cases"])
    assert counts == dict(directed=4336, persistent_interleaved=282, real_linux=282,
                          linux_verification_syscalls=4512, exact_start_end_guards=66,
                          inaccessible_shape_guards=12, unsupported_inaccessible_roots=3,
                          compiled_normal_return_controls=33, invalid_loan_compile_controls=5,
                          host_supervisor_controls=2)
    counts["protected_children"] = 81
    assert len(report["controls"]["runtime"]) == 33
    assert all(row["normal_return"] and row["status"] == "DETECTED"
               for row in report["controls"]["runtime"])
    assert len(report["controls"]["compile_errors"]) == 5
    assert all(row["status"] == "REJECTED" and len(row["runs"]) == 2
               and all(run["exit"] == 2 for run in row["runs"])
               for row in report["controls"]["compile_errors"])
    prelink = report["build"]["prelink"]
    assert (prelink["objects"], prelink["records"], prelink["relocations"]) == (22, 51, 35)
    assert prelink["native_gate"]["object_capacity"] == 24
    assert report["full_linux_acceptance"] == "HOLD" and report["guest_executions"] == 0
    for name, digest in report["source_inputs"].items():
        assert identity(campaign / "inputs" / name)["sha256"] == digest, name
    for name in ("directed", "interleaved", "linux"):
        assert identity(campaign / (name + ".json"))["sha256"] == report[name]["history_sha256"]
    assert identity(campaign / "host-supervisor-controls.json")["sha256"] == (
        report["host_supervisor_controls"]["report_sha256"])
    campaign_files = sorted(path for path in campaign.rglob("*") if path.is_file())
    assert len(campaign_files) == 1265
    files = {"campaign/" + str(path.relative_to(campaign)): path for path in campaign_files}
    tools = report["build"]["tools"]
    for name, row in tools.items():
        path = Path(row["path"]).resolve()
        assert identity(path)["sha256"] == row["sha256"], name
        files["toolchains/" + name] = path
    files["launch/combined-output.log"] = args.launch_log.resolve()
    log_lines = args.launch_log.read_text().splitlines()
    command_start = next(i for i, line in enumerate(log_lines)
                         if line.startswith("python3 -I -S -B tests/test_hia_linux_vfs_dispatch.py"))
    command_lines = []
    for line in log_lines[command_start:]:
        command_lines.append(line)
        if not line.endswith("\\"):
            break
    command_text = "\n".join(command_lines)
    command = shlex.split(command_text.replace("\\\n", " "))
    assert command[-2:] == ["--output", str(campaign)]
    invocation = work / "invocation.json"
    invocation.write_bytes(wire(dict(
        expanded_test_command=command, expanded_test_command_text=command_text,
        make_target_reported_by_runner="test-linux-vfs-dispatch",
        original_shell_argv_independently_retained=False,
        working_directory=str(ROOT), exit_code_reported_by_runner=0,
        metadata_written_after_execution=True,
        command_source="reconstructed from original make log's expanded test command",
        exit_source="root agent's completed exec session 20158, exit 0, reported in handoff",
        output_log_original_path=str(args.launch_log.resolve()),
        campaign_report_sha256=EXPECTED_REPORT)))
    files["launch/invocation.json"] = invocation
    manifest = {}
    archives = [pack_tar(files, work, "campaign-originals.tar.xz", manifest)]
    assert len(manifest) == len(campaign_files) + len(tools) + 2
    for path in campaign_files:
        row = manifest["campaign/" + str(path.relative_to(campaign))]
        assert identity(path) == {key: row[key] for key in ("bytes", "sha256", "mode")}
    (OUTPUT / "artifact-index.json").write_bytes(wire(dict(
        schema="heptakernel.native-linux-vfs-dispatch-legacy-artifact-index.v1",
        original_files=manifest)))
    summary = dict(
        schema="heptakernel.native-linux-vfs-dispatch-legacy-evidence.v1",
        status="PASS", campaign=campaign.name, campaign_report_sha256=EXPECTED_REPORT,
        full_linux_acceptance="HOLD", guest_executions=0,
        exact_historical_profile=dict(objects=22, abi_records=51, relocations=35,
                                      gate_limit=24, gate_output_bytes=256),
        counts=counts, linux_kernel=report["linux"]["linux_release"],
        pinned_linux_kernel_execution_claimed=False,
        all_source_and_loaded_text_inputs_reread=report["all_source_and_loaded_text_inputs_reread"],
        complete_loaded_text_unchanged=report["loaded_router"]["full_loaded_text_unchanged"],
        frozen_source_inputs=report["source_inputs"], frozen_source_count=len(report["source_inputs"]),
        frozen_campaign_inputs_rehashed=True, current_worktree_identity_claimed=False,
        campaign_original_file_count=len(campaign_files),
        campaign_original_file_bytes=sum(row["bytes"] for name, row in manifest.items()
                                         if name.startswith("campaign/")),
        retained_original_file_count=len(manifest),
        retained_original_file_bytes=sum(row["bytes"] for row in manifest.values()),
        archives=archives, tools=tools,
        artifact_index_sha256=identity(OUTPUT / "artifact-index.json")["sha256"],
        part_limit_bytes=PART_BYTES, all_retained_parts_at_most_4_mib=True,
        original_campaign_deleted_or_modified=False, remote_ci_success_claimed=False,
        raw_history_retention="all original files retained; original suite stored comparison histories and hashes, not every before/after root image")
    (OUTPUT / "summary.json").write_bytes(wire(summary))
    restored_dir = work / "restored"
    process = subprocess.run([sys.executable, "-I", "-S", "-B", str(OUTPUT / "restore-evidence.py"),
                              "--output", str(restored_dir)], capture_output=True, timeout=300)
    (OUTPUT / "restore.stdout").write_bytes(process.stdout)
    (OUTPUT / "restore.stderr").write_bytes(process.stderr)
    assert process.returncode == 0, (process.returncode, process.stderr)
    restored = json.loads(process.stdout)
    assert restored["status"] == "PASS" and restored["restored_original_files"] == len(manifest)
    for name, path in files.items():
        assert identity(restored_dir / name) == identity(path), name
    summary["independent_restore"] = dict(status="PASS", original_files_restored=len(manifest),
        all_original_files_matched_again=True,
        stdout_sha256=identity(OUTPUT / "restore.stdout")["sha256"],
        stderr_sha256=identity(OUTPUT / "restore.stderr")["sha256"])
    (OUTPUT / "summary.json").write_bytes(wire(summary))
    print(json.dumps(dict(status="PASS", counts=counts, archives=archives,
                         retained_original_files=len(manifest),
                         independent_restore=summary["independent_restore"]), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
