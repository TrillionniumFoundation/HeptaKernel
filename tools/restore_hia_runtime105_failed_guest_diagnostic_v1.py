#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the pinned successful build from failed guest run 52919358826.

This diagnostic transport never qualifies the failed workflow as a successful
checkpoint. The immutable uploaded ZIP pins both its complete tar and index;
the index in turn pins every original report, source, tool, image and mode.
The successful-checkpoint selector and original archive readers are unchanged.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import zipfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("Failed-guest diagnostic restoration requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_runtime105_checkpoint_v1 as strict
from restore_hia_runtime105_failed_diagnostic_v1 import write_member

SCHEMA = "heptakernel.runtime105-failed-guest-diagnostic-restoration.v1"
RUN_ID = 52919358826
ARTIFACT_ID = 18319201391
SOURCE_COMMIT = "3f3b5eccbcb210ed7e6414c212cddbf54201c3e3"
NAME = "production-kernel-entry-v3-52919358826-1"
DESTINATION = Path("/__w/_temp") / NAME
SOURCE_ROOT = Path("/__w/HeptaKernel/HeptaKernel")
ZIP_BYTES = 88518744
ZIP_SHA256 = "4ad92a66db99d0a34cfd59f5b163e9ebbcb86afeeb8cf2e1dc5d0cf2d7401b3e"
ARCHIVE_BYTES = 71779236
ARCHIVE_SHA256 = "61899e1cc6fe9975d259bc9ca329f48493b867d0e2c57c9b0a4d3118077b9970"
INDEX_BYTES = 16739092
INDEX_SHA256 = "0b87448737761311dd00f2c63220005460f5737d465ed34981b602cd87859605"
REPORT_BYTES = 6907194
REPORT_SHA256 = "f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47"
MEMBERS = 34448
PAYLOAD_BYTES = 1159426413
PROVIDER = "tools/disk_init_user_entry_runtime_provider_v1.py"


def identity_fields(row):
    return {name: row[name] for name in ("path", "bytes", "sha256")}


def metadata(run_path, artifact_path):
    run, run_identity = strict.read_json(run_path)
    artifact, artifact_identity = strict.read_json(artifact_path)
    assert run["id"] == RUN_ID and run["run_attempt"] == 1
    assert run["status"] == "completed" and run["conclusion"] == "failure"
    assert run["head_sha"] == SOURCE_COMMIT and run["head_branch"] == "main"
    assert run["path"] == strict.WORKFLOW and run["event"] in ("push", "workflow_dispatch")
    assert run["repository"]["full_name"] == run["head_repository"]["full_name"] == strict.REPOSITORY
    assert artifact["id"] == ARTIFACT_ID and artifact["name"] == NAME
    assert artifact["size_in_bytes"] == ZIP_BYTES and artifact["expired"] is False
    assert artifact["digest"] == "sha256:" + ZIP_SHA256
    assert artifact["workflow_run"]["id"] == RUN_ID
    assert artifact["workflow_run"]["head_sha"] == SOURCE_COMMIT
    return run, dict(run=run_identity, artifact=artifact_identity)


def unpack_zip(packed, directory):
    """Only the two exact members of the byte-pinned ZIP may be published."""
    before = strict.regular(packed)
    assert (before["bytes"], before["sha256"]) == (ZIP_BYTES, ZIP_SHA256)
    expected = {NAME + ".tar.xz", NAME + ".tar.xz.index.json"}
    assert not os.path.lexists(directory)
    directory.mkdir(mode=0o700)
    result = {}
    with zipfile.ZipFile(packed) as archive:
        members = archive.infolist()
        assert len(members) == 2 and {member.filename for member in members} == expected
        for member in members:
            assert not member.is_dir() and not member.flag_bits & 1
            assert (member.external_attr >> 16) & 0o170000 in (0, stat.S_IFREG)
            limit = ARCHIVE_BYTES if member.filename.endswith(".tar.xz") else INDEX_BYTES
            assert member.file_size == limit
            path = directory / member.filename
            count, digest = 0, hashlib.sha256()
            with archive.open(member) as source, path.open("xb") as sink:
                while block := source.read(strict.CHUNK):
                    count += len(block)
                    assert count <= limit
                    digest.update(block)
                    sink.write(block)
            assert count == member.file_size
            actual = strict.regular(path)
            assert (actual["bytes"], actual["sha256"]) == (count, digest.hexdigest())
            result[member.filename] = actual
    assert strict.regular(packed) == before
    archive_identity = result[NAME + ".tar.xz"]
    assert (archive_identity["bytes"], archive_identity["sha256"]) == (ARCHIVE_BYTES, ARCHIVE_SHA256)
    index_identity = result[NAME + ".tar.xz.index.json"]
    assert (index_identity["bytes"], index_identity["sha256"]) == (INDEX_BYTES, INDEX_SHA256)
    return before, result


def validate_index(index, archive):
    assert index["schema"] == "heptakernel.production-entry-ci-archive.v3"
    assert index["status"] == "ARCHIVE_READBACK_PASS" and index["archive_phase"] == "final"
    assert index["archive"] == archive.name == NAME + ".tar.xz"
    assert (index["bytes"], index["sha256"]) == (ARCHIVE_BYTES, ARCHIVE_SHA256)
    assert type(index["root_mode"]) is int and index["root_mode"] == 0o700
    rows = index["files"]
    assert type(rows) is dict and len(rows) == MEMBERS
    assert type(index["members"]) is int and index["members"] == MEMBERS
    total = 0
    for name, row in rows.items():
        path = strict.safe(name)
        assert type(row) is dict and row["kind"] in ("file", "directory")
        assert type(row["mode"]) is int and 0 <= row["mode"] <= 0o777
        if row["kind"] == "file":
            assert set(row) == {"kind", "mode", "bytes", "sha256"}
            assert type(row["bytes"]) is int and 0 <= row["bytes"] <= strict.MAX_PAYLOAD_BYTES
            assert re.fullmatch("[0-9a-f]{64}", row["sha256"])
            total += row["bytes"]
        else:
            assert set(row) == {"kind", "mode"}
        for parent in path.parents:
            if str(parent) != ".":
                assert rows[str(parent)]["kind"] == "directory"
    assert total == PAYLOAD_BYTES
    for name in ("context.json", "workflow-source.yml", "entry/report.json",
                 "entry/runtime105/report.json", "qemu/report.json", "execution.stderr", "execution.exitcode"):
        assert rows[name]["kind"] == "file" and rows[name]["bytes"] <= strict.MAX_INDEX_BYTES
    assert "entry/execution/report.json" not in rows and "entry/aggregate/report.json" not in rows
    report = rows["entry/runtime105/report.json"]
    assert (report["bytes"], report["sha256"]) == (REPORT_BYTES, REPORT_SHA256)
    return rows, total


def restore(packed, run_path, artifact_path, output):
    packed, run_path, artifact_path, output = map(lambda p: Path(p).resolve(),
                                                (packed, run_path, artifact_path, output))
    started = time.monotonic_ns()
    assert not os.path.lexists(output) and output.parent == output.parent.resolve(strict=True)
    assert not os.path.lexists(DESTINATION)
    for path in (packed, run_path, artifact_path, output):
        assert not path.is_relative_to(DESTINATION) and not path.is_relative_to(SOURCE_ROOT)
    run, metadata_identities = metadata(run_path, artifact_path)
    output.mkdir(mode=0o700)
    packed_identity, zip_members = unpack_zip(packed, output / "archive-members")
    archive = output / "archive-members" / (NAME + ".tar.xz")
    index_path = archive.with_name(archive.name + ".index.json")
    index, index_identity = strict.read_json(index_path)
    rows, payload_bytes = validate_index(index, archive)
    assert index_identity == zip_members[index_path.name]
    captured = {}
    print("VALIDATING_COMPLETE_ORIGINAL_ARCHIVE", flush=True)
    payload = strict.visit_archive(archive, rows, captured=captured)
    assert payload == dict(members=MEMBERS, bytes=payload_bytes)
    assert set(captured) == {"context.json", "entry/report.json", "entry/runtime105/report.json", "qemu/report.json"}
    context = captured["context.json"]
    assert context["schema"] == "heptakernel.production-entry-ci-context.v3"
    assert context["source_commit"] == context["github"]["GITHUB_SHA"] == SOURCE_COMMIT
    assert context["github"]["GITHUB_RUN_ID"] == str(RUN_ID)
    assert context["github"]["GITHUB_RUN_ATTEMPT"] == "1"
    assert context["github"]["GITHUB_EVENT_NAME"] == run["event"]
    workflow = context["workflow"]
    assert workflow["path"] == str(SOURCE_ROOT / strict.WORKFLOW)
    assert (workflow["bytes"], workflow["sha256"]) == (rows["workflow-source.yml"]["bytes"], rows["workflow-source.yml"]["sha256"])
    for name in ("entry/report.json", "entry/runtime105/report.json", "qemu/report.json"):
        assert captured[name]["output"] == str(DESTINATION / Path(name).parent)
    entry = captured["entry/report.json"]
    assert entry["schema"] == "heptakernel.production-kernel-entry.v3"
    assert entry["status"] == "BUILT" and entry["mode"] == "fresh" and entry["native_objects"] == 105
    report_row = rows["entry/runtime105/report.json"]
    assert entry["composition_report"] == dict(path=str(DESTINATION / "entry/runtime105/report.json"),
        bytes=report_row["bytes"], sha256=report_row["sha256"])
    assert strict.regular(archive) == zip_members[archive.name]
    assert strict.regular(index_path) == index_identity
    print("COMPLETE_ORIGINAL_ARCHIVE_VALIDATED", json.dumps(payload, sort_keys=True), flush=True)
    DESTINATION.parent.mkdir(parents=True, exist_ok=True)
    assert DESTINATION.parent == DESTINATION.parent.resolve(strict=True)
    DESTINATION.mkdir(mode=0o700)
    root_fd = os.open(DESTINATION, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        consume = lambda name, row, stream: write_member(root_fd, name, row, stream)
        assert strict.visit_archive(archive, rows, consume) == payload
    finally:
        os.close(root_fd)
    directories = (name for name, row in rows.items() if row["kind"] == "directory")
    for name in sorted(directories, key=lambda n: len(strict.safe(n).parts), reverse=True):
        (DESTINATION / name).chmod(rows[name]["mode"])
    strict.tree_snapshot(DESTINATION, rows)
    assert stat.S_IMODE(DESTINATION.stat().st_mode) == 0o700
    report, report_identity = strict.read_json(DESTINATION / "entry/runtime105/report.json")
    assert report["schema"] == "heptakernel.disk-init-user-entry-runtime-build.v1"
    assert report["status"] == "BUILT" and report["native_linked_object_count"] == 105
    assert report["runtime_qualified"] is False and report["default_runtime_installed"] is False
    assert report["guest_executions"] == report["hia_compiler_invocations"] == report["new_native_calls"] == 0
    assert report["full_linux_acceptance"] == "HOLD"
    assert len(report["source_inputs"]) == 617 and PROVIDER not in report["source_inputs"]
    assert identity_fields(report_identity) == entry["composition_report"]
    failure = DESTINATION / "execution.stderr"
    failure_text = failure.read_text()
    assert "disk_init_user_entry_runtime_provider_v1.py" in failure_text
    assert 'anonymous["physical_binding"]' in failure_text and "KeyError: 'physical_binding'" in failure_text
    assert (DESTINATION / "execution.exitcode").read_text().strip() == "2"
    tool_identities = {}
    assert set(report["tools"]) == {"cc", "ld", "nm", "objcopy", "objdump", "python"}
    for name, row in report["tools"].items():
        actual = strict.regular(Path(row["path"]))
        assert identity_fields(actual) == row, ("original tool identity differs", name)
        tool_identities[name] = actual
    assert report["tools"]["python"] == identity_fields(strict.regular(Path(sys.executable).resolve()))
    for name, row in zip_members.items():
        assert strict.regular(output / "archive-members" / name) == row
    assert strict.regular(packed) == packed_identity
    assert strict.regular(run_path) == metadata_identities["run"]
    assert strict.regular(artifact_path) == metadata_identities["artifact"]
    result = dict(schema=SCHEMA, status="DIAGNOSTIC_INPUTS_RESTORED", source_run_id=RUN_ID,
        source_artifact_id=ARTIFACT_ID, source_commit=SOURCE_COMMIT, source_run_conclusion="failure",
        original_build_status="BUILT", original_root=str(DESTINATION), original_source_root=str(SOURCE_ROOT),
        packed_zip=packed_identity, zip_members=zip_members, metadata=metadata_identities,
        payload=payload, original_build_report=report_identity, original_failure_stderr=strict.regular(failure),
        exact_original_tools=tool_identities, consumer_provider_absent_from_build_source_closure=True,
        complete_zip_pins_index_and_every_report=True, all_archive_members_reverified=True,
        complete_xz_stream_and_tar_end_reverified=True, archive_metadata_validated_before_publication=True,
        all_restored_bytes_sizes_modes_reverified=True, original_paths_preserved=True,
        original_reports_rewritten=False, successful_checkpoint_selected=False,
        new_hia_compiler_invocations=0, new_native_subject_calls=0, new_guest_executions=0,
        runtime_qualified=False, default_runtime_installed=False, full_linux_acceptance="HOLD",
        reader=strict.regular(Path(__file__).resolve()),
        strict_reader=strict.regular(Path(strict.__file__).resolve()), elapsed_ns=time.monotonic_ns() - started)
    strict.save(output / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("zip", "run", "artifact", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "use python3 -I -S -B"
    result = restore(args.zip, args.run, args.artifact, args.output)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
