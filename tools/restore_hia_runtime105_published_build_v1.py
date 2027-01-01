#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore the original runtime105 build embedded in its published guest archive.

This transport retains every original build, provenance, member, mode, tool and
path check. Original guest results are not reissued as new execution.
"""
from __future__ import annotations
import argparse
import hashlib
import inspect
import os
from pathlib import Path
import re
import stat
import sys
import time
import json

if sys.flags.optimize or not __debug__:
    raise SystemExit("Published build restoration requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_runtime105_failed_guest_diagnostic_v1 as original
strict = original.strict
identity_fields = original.identity_fields
metadata = original.metadata
validate_index = original.validate_index
write_member = original.write_member
DESTINATION, SOURCE_ROOT = original.DESTINATION, original.SOURCE_ROOT
NAME, RUN_ID, ARTIFACT_ID = original.NAME, original.RUN_ID, original.ARTIFACT_ID
SOURCE_COMMIT, MEMBERS, PROVIDER = original.SOURCE_COMMIT, original.MEMBERS, original.PROVIDER
SCHEMA = "heptakernel.runtime105-published-build-restoration.v1"
ORIGINAL_SHA256 = "370af3ee7c3a872bbe3a433855b7b93cb3bd03b9c301ba718072770ec809135e"
PUBLICATION_BYTES = 95460968
PUBLICATION_SHA256 = "ca840073748bf7498adbe526173cb4b09c681ee72e80f7ddde1e6f0393f891ff"
PUBLICATION_INDEX_BYTES = 1179803
PUBLICATION_INDEX_SHA256 = "6183f910325b6c0af4f8b7379bcabba14963958d1989ffa3944bcacba9dceece"
PUBLICATION_MEMBERS = 5718
PUBLICATION_PAYLOAD_BYTES = 632129454


def derivation():
    original_path = Path(original.__file__).resolve()
    assert hashlib.sha256(original_path.read_bytes()).hexdigest() == ORIGINAL_SHA256
    restored = inspect.getsource(restore)
    for before, after, count in reversed(REPLACEMENTS):
        assert restored.count(after) == count, ("restoration derivation count", count)
        restored = restored.replace(after, before)
    assert restored == inspect.getsource(original.restore)
    return dict(original_reader=strict.regular(original_path),
                complete_original_restore_function_reverse_bound=True,
                original_build_provenance_member_mode_path_and_tool_checks_retained=True,
                transport="published archive and exact embedded original archive/index",
                old_zip_transport_removed=True, runtime_qualification_added=False)


def extract_embedded(archive, index_path, output):
    archive_identity = strict.regular(archive)
    index, index_identity = strict.read_json(index_path)
    assert (archive_identity["bytes"], archive_identity["sha256"]) == (
        PUBLICATION_BYTES, PUBLICATION_SHA256)
    assert (index_identity["bytes"], index_identity["sha256"]) == (
        PUBLICATION_INDEX_BYTES, PUBLICATION_INDEX_SHA256)
    assert index["schema"] == "heptakernel.runtime105-failed-guest-resume-archive.v1"
    assert index["status"] == "ARCHIVE_READBACK_PASS" and index["root_mode"] == 0o700
    assert index["archive"] == dict(path="/work/work.tar.xz", mode=0o644,
                                   bytes=PUBLICATION_BYTES, sha256=PUBLICATION_SHA256)
    assert index["original_artifact_id"] == ARTIFACT_ID
    assert index["original_run_conclusion"] == "failure"
    assert index["payload"] == dict(members=PUBLICATION_MEMBERS, bytes=PUBLICATION_PAYLOAD_BYTES)
    rows = index["files"]
    assert type(rows) is dict and len(rows) == PUBLICATION_MEMBERS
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
    assert total == PUBLICATION_PAYLOAD_BYTES
    selected = {
        "run.json": "run.json",
        "artifact.json": "artifact.json",
        "restoration/archive-members/" + NAME + ".tar.xz": NAME + ".tar.xz",
        "restoration/archive-members/" + NAME + ".tar.xz.index.json": NAME + ".tar.xz.index.json",
    }
    assert all(rows[name]["kind"] == "file" for name in selected)
    output.mkdir(mode=0o700)
    observed = {}
    def consume(name, row, stream):
        if row["kind"] == "directory":
            return
        digest, count = hashlib.sha256(), 0
        sink = (output / selected[name]).open("xb") if name in selected else None
        try:
            while block := stream.read(strict.CHUNK):
                count += len(block)
                assert count <= row["bytes"]
                digest.update(block)
                if sink is not None:
                    sink.write(block)
            assert count == row["bytes"] and digest.hexdigest() == row["sha256"]
            if sink is not None:
                sink.flush()
                os.fchmod(sink.fileno(), row["mode"])
        finally:
            if sink is not None:
                sink.close()
        if name in selected:
            observed[selected[name]] = strict.regular(output / selected[name])
    payload = strict.visit_archive(archive, rows, consume)
    assert payload == dict(members=PUBLICATION_MEMBERS, bytes=PUBLICATION_PAYLOAD_BYTES)
    assert set(observed) == set(selected.values())
    assert strict.regular(archive) == archive_identity
    assert strict.regular(index_path) == index_identity
    return dict(archive=archive_identity, index=index_identity, payload=payload,
                embedded_original_files=observed, all_outer_members_reverified=True,
                complete_outer_xz_stream_and_tar_end_reverified=True), observed


REPLACEMENTS = (('def restore(packed, run_path, artifact_path, output):\n    packed, run_path, artifact_path, output = map(lambda p: Path(p).resolve(),\n                                                (packed, run_path, artifact_path, output))\n    started = time.monotonic_ns()\n    assert not os.path.lexists(output) and output.parent == output.parent.resolve(strict=True)\n    assert not os.path.lexists(DESTINATION)\n    for path in (packed, run_path, artifact_path, output):\n        assert not path.is_relative_to(DESTINATION) and not path.is_relative_to(SOURCE_ROOT)\n    run, metadata_identities = metadata(run_path, artifact_path)\n    output.mkdir(mode=0o700)\n    packed_identity, zip_members = unpack_zip(packed, output / "archive-members")\n    archive = output / "archive-members" / (NAME + ".tar.xz")\n    index_path = archive.with_name(archive.name + ".index.json")\n', 'def restore(published_archive, published_index, output):\n    published_archive, published_index, output = map(lambda p: Path(p).resolve(),\n                                                      (published_archive, published_index, output))\n    started = time.monotonic_ns()\n    derivation_result = derivation()\n    assert not os.path.lexists(output) and output.parent == output.parent.resolve(strict=True)\n    assert not os.path.lexists(DESTINATION)\n    for path in (published_archive, published_index, output):\n        assert not path.is_relative_to(DESTINATION) and not path.is_relative_to(SOURCE_ROOT)\n    output.mkdir(mode=0o700)\n    publication, zip_members = extract_embedded(published_archive, published_index, output / "archive-members")\n    packed, packed_identity = published_archive, publication["archive"]\n    run_path, artifact_path = output / "archive-members/run.json", output / "archive-members/artifact.json"\n    run, metadata_identities = metadata(run_path, artifact_path)\n    archive = output / "archive-members" / (NAME + ".tar.xz")\n    index_path = archive.with_name(archive.name + ".index.json")\n', 1), ('zip_members', 'embedded_members', 6), ('packed_zip=packed_identity', 'published_archive=packed_identity', 1), ('complete_zip_pins_index_and_every_report=True', 'complete_published_archive_pins_index_and_every_report=True', 1), ('        reader=strict.regular(Path(__file__).resolve()),', '        publication=publication, derivation=derivation_result,\n        reader=strict.regular(Path(__file__).resolve()),', 1))

def restore(published_archive, published_index, output):
    published_archive, published_index, output = map(lambda p: Path(p).resolve(),
                                                      (published_archive, published_index, output))
    started = time.monotonic_ns()
    derivation_result = derivation()
    assert not os.path.lexists(output) and output.parent == output.parent.resolve(strict=True)
    assert not os.path.lexists(DESTINATION)
    for path in (published_archive, published_index, output):
        assert not path.is_relative_to(DESTINATION) and not path.is_relative_to(SOURCE_ROOT)
    output.mkdir(mode=0o700)
    publication, embedded_members = extract_embedded(published_archive, published_index, output / "archive-members")
    packed, packed_identity = published_archive, publication["archive"]
    run_path, artifact_path = output / "archive-members/run.json", output / "archive-members/artifact.json"
    run, metadata_identities = metadata(run_path, artifact_path)
    archive = output / "archive-members" / (NAME + ".tar.xz")
    index_path = archive.with_name(archive.name + ".index.json")
    index, index_identity = strict.read_json(index_path)
    rows, payload_bytes = validate_index(index, archive)
    assert index_identity == embedded_members[index_path.name]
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
    assert strict.regular(archive) == embedded_members[archive.name]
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
    for name, row in embedded_members.items():
        assert strict.regular(output / "archive-members" / name) == row
    assert strict.regular(packed) == packed_identity
    assert strict.regular(run_path) == metadata_identities["run"]
    assert strict.regular(artifact_path) == metadata_identities["artifact"]
    result = dict(schema=SCHEMA, status="DIAGNOSTIC_INPUTS_RESTORED", source_run_id=RUN_ID,
        source_artifact_id=ARTIFACT_ID, source_commit=SOURCE_COMMIT, source_run_conclusion="failure",
        original_build_status="BUILT", original_root=str(DESTINATION), original_source_root=str(SOURCE_ROOT),
        published_archive=packed_identity, embedded_members=embedded_members, metadata=metadata_identities,
        payload=payload, original_build_report=report_identity, original_failure_stderr=strict.regular(failure),
        exact_original_tools=tool_identities, consumer_provider_absent_from_build_source_closure=True,
        complete_published_archive_pins_index_and_every_report=True, all_archive_members_reverified=True,
        complete_xz_stream_and_tar_end_reverified=True, archive_metadata_validated_before_publication=True,
        all_restored_bytes_sizes_modes_reverified=True, original_paths_preserved=True,
        original_reports_rewritten=False, successful_checkpoint_selected=False,
        new_hia_compiler_invocations=0, new_native_subject_calls=0, new_guest_executions=0,
        runtime_qualified=False, default_runtime_installed=False, full_linux_acceptance="HOLD",
        publication=publication, derivation=derivation_result,
        reader=strict.regular(Path(__file__).resolve()),
        strict_reader=strict.regular(Path(strict.__file__).resolve()), elapsed_ns=time.monotonic_ns() - started)
    strict.save(output / "report.json", result)
    return result


def forbid_execution(event, args):
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                 "os.fork", "os.forkpty", "ctypes.dlopen"):
        raise RuntimeError("Published build transport cannot execute external code: " + event)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert not args.archive.is_symlink() and not args.index.is_symlink() and not args.output.is_symlink()
    sys.addaudithook(forbid_execution)
    result = restore(args.archive, args.index, args.output)
    print(json.dumps({key: result[key] for key in (
        "schema", "status", "source_run_id", "source_commit", "original_root",
        "payload", "new_hia_compiler_invocations", "new_native_subject_calls",
        "new_guest_executions", "runtime_qualified", "full_linux_acceptance")}, sort_keys=True))


if __name__ == "__main__":
    main()
