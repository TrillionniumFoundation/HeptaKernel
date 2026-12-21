#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the pinned completed producer archive and retain one exact compiler.

This operation performs no compiler, subject, native-library or guest call.
Every regular archive member is read and hashed. Only the named compiler is
materialized as an executable; its bytes are the already qualified producer.
"""
from __future__ import annotations
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("producer archive binding requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import x86_tls_snapshot_build_support as native

COMMIT = "186f95939a37f129497d0369aee9e545f5a87870"
QUALIFIED_SOURCE = "423908bbcdbf1c3eed1b7ebe2a53a19d571b9c65"
PREFIX = "validation/kernel-buffer-local-423908b"
ARCHIVE_NAME = "complete-evidence.tar.xz"
ARCHIVE_BYTES = 441520
ARCHIVE_SHA256 = "9d9b93507f88af0fd6845af14e2d219785570d3c471d5cf0224efdd42eac3eec"
BLOBS = {
    ARCHIVE_NAME: "4115a47164418a1c188c196973b4767d7d6c21df",
    "archive-manifest.json": "81870bf5703d71fa0ceca9679d3c3106c3646d14",
    "archive-readback.json": "8c261601bec3299bb3b1beab1e657c84a58d33da",
    "source-binding.json": "7b338585570f0c7036c4ccf8c7afbf8f199cc065",
    "report.json": "b898adcd5fa5ae816673066fa7d07032833bd3b2",
}
SCHEMA = "heptakernel.x86-tls-snapshot-prepared-producer.v1"
SOURCE_ALIASES = {
    "project/tools/check_hia_kernel_buffer_stack.py":
        "project/tools/check_disk_init_boot_stack.py",
}
# Canonical checker reviewed at fba02a1034d27ef17ffe0278192a88a1589c9903:
# exact REP byte/rendering binding; independent archived typed pins are unchanged.
LEGACY_CHECKER_SHA256 = "5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb"
sha, identity = native.sha, native.identity


def source_paths():
    return native.source_paths() | {
        Path(__file__).resolve(), ROOT / "tools/check_disk_init_boot_stack.py"}


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def prepare(checkout, output):
    checkout, output = Path(checkout).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    git = Path(shutil.which("git") or "").resolve()
    assert git.is_file()
    def revision(*args):
        return subprocess.check_output([str(git), "-C", str(checkout), *args]).strip()
    assert revision("rev-parse", "HEAD").decode() == COMMIT
    assert revision("status", "--porcelain", "--untracked-files=normal", "-z") == b""
    source_rows, raw_inputs = {}, {}
    for name, expected_blob in BLOBS.items():
        path = checkout / PREFIX / name
        raw = path.read_bytes()
        assert git_blob(raw) == expected_blob
        assert revision("rev-parse", "HEAD:" + PREFIX + "/" + name).decode() == expected_blob
        saved = output / "archive-inputs" / name
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(raw)
        source_rows[name] = dict(original=identity(path), saved=identity(saved), git_blob=expected_blob)
        raw_inputs[name] = raw
    archive = raw_inputs[ARCHIVE_NAME]
    assert len(archive) == ARCHIVE_BYTES and sha(archive) == ARCHIVE_SHA256
    inventory = json.loads(raw_inputs["archive-manifest.json"])
    assert inventory["source_commit"] == QUALIFIED_SOURCE and inventory["native_subject_calls"] == 745
    files = inventory["files"]
    assert len(files) == 664
    readback = json.loads(raw_inputs["archive-readback.json"])
    assert readback["status"] == "PASS" and readback["complete_member_roundtrip"]
    assert (readback["archive_bytes"], readback["archive_sha256"]) == (ARCHIVE_BYTES, ARCHIVE_SHA256)
    assert (readback["members"], readback["original_files_reread"],
            readback["total_original_bytes"]) == (665, 664, 13806655)
    members = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:xz") as bundle:
        for row in bundle:
            name = row.name
            relative = PurePosixPath(name)
            assert row.isfile() and not relative.is_absolute() and ".." not in relative.parts
            assert name not in members and str(relative) == name
            stream = bundle.extractfile(row)
            assert stream is not None
            raw = stream.read()
            assert len(raw) == row.size
            members[name] = raw
    assert len(members) == 665
    extra = set(members) - set(files)
    assert len(extra) == 1 and set(files) <= set(members)
    inventory_member = extra.pop()
    assert members[inventory_member] == raw_inputs["archive-manifest.json"]
    total = 0
    for name, meta in files.items():
        raw = members[name]
        assert len(raw) == meta["bytes"] and sha(raw) == meta["sha256"]
        total += len(raw)
    assert total == 13806655
    assert members["qualification/report.json"] == raw_inputs["report.json"]
    assert members["source-binding.json"] == raw_inputs["source-binding.json"]
    historical = json.loads(raw_inputs["report.json"])
    binding = json.loads(raw_inputs["source-binding.json"])
    assert historical["status"] == "PASS" and historical["all_four_native_compilers_byte_identical"]
    assert historical["normal_subjects"]["native_subject_calls"] == 745
    assert len(historical["normal_subjects"]["subjects"]) == 27
    assert len(historical["preserved"]["original_complete_objects"]) == 37
    assert len(historical["compiler_refusals"]) == 7
    assert historical["artifact_files_reread"] == 628
    assert historical["runtime_qualified"] is False and historical["full_linux_acceptance"] == "HOLD"
    assert binding["source_commit"] == QUALIFIED_SOURCE and binding["strict_git_status_empty"]
    assert binding["upstream_nested_inside_project"] and len(binding["source_inputs"]) == 66
    inputs = {row["path"]: row for row in binding["source_inputs"]}
    assert set(inputs) == set(historical["source_inputs"]) and len(inputs) == 66
    for name, meta in historical["source_inputs"].items():
        raw = members["qualification/inputs/" + name]
        assert len(raw) == meta["bytes"] and sha(raw) == meta["sha256"]
        assert (inputs[name]["bytes"], inputs[name]["sha256"], inputs[name]["git_blob"]) == (
            len(raw), sha(raw), git_blob(raw))
    compilers = [members["qualification/compiler-" + str(i)] for i in range(4)]
    assert all(len(raw) == native.COMPILER_BYTES and sha(raw) == native.COMPILER_SHA256
               for raw in compilers)
    assert all(raw == compilers[0] for raw in compilers)
    assert historical["compiler"]["bytes"] == binding["compiler"]["bytes"] == native.COMPILER_BYTES
    assert historical["compiler"]["sha256"] == binding["compiler"]["sha256"] == native.COMPILER_SHA256
    compiler = output / "compiler-3"
    compiler.write_bytes(compilers[3]); compiler.chmod(0o755)
    current_inputs, source_mapping = {}, {}
    for path in sorted(native.source_paths()):
        key = "project/" + str(path.relative_to(ROOT))
        archived_key = SOURCE_ALIASES.get(key, key)
        if archived_key not in inputs:
            continue
        raw = path.read_bytes()
        assert raw == members["qualification/inputs/" + archived_key]
        current_inputs[key] = identity(path)
        source_mapping[key] = archived_key
    assert source_mapping["project/tools/check_hia_kernel_buffer_stack.py"] == \
        "project/tools/check_disk_init_boot_stack.py"
    legacy_checker = ROOT / "tools/check_disk_init_boot_stack.py"
    assert sha(legacy_checker.read_bytes()) == LEGACY_CHECKER_SHA256
    assert "project/src/hia_kernel_buffer_compiler.hepta" in current_inputs
    assert "project/tools/kernel_buffer_contract.py" in current_inputs
    for name, row in source_rows.items():
        assert identity(row["original"]["path"]) == row["original"]
        assert identity(row["saved"]["path"]) == row["saved"]
    assert revision("rev-parse", "HEAD").decode() == COMMIT
    assert revision("status", "--porcelain", "--untracked-files=normal", "-z") == b""
    report = dict(schema=SCHEMA, status="PREPARED", archive_checkout_commit=COMMIT,
        original_qualification_source_commit=QUALIFIED_SOURCE,
        original_qualification_kind="local-qualified-5",
        independent_same_producer_ci_run=49340737632,
        compiler=identity(compiler), source_files=source_rows,
        archive_members_reread=len(members), original_files_reread=len(files),
        original_bytes_reread=total, inventory_member=inventory_member,
        historical_source_inputs_reread=len(inputs),
        current_shared_source_inputs=current_inputs,
        current_to_archived_source_inputs=source_mapping,
        legacy_boot_stack_checker=identity(legacy_checker),
        typed_stack_observer_relocated_byte_identically=True,
        all_four_archived_compilers_byte_identical=True,
        git=identity(git), preparer=identity(Path(__file__)),
        compiler_invocations=0, host_subject_calls=0, guest_executions=0,
        archived_subjects_executed=0, new_producer_qualification=False,
        runtime_qualified=False, full_linux_acceptance="HOLD")
    native.write_json(output / "report.json", report)
    return report



def verify_prepared(path):
    path = Path(path).resolve()
    before = path.read_bytes()
    report = json.loads(before)
    assert report["schema"] == SCHEMA and report["status"] == "PREPARED"
    assert report["archive_checkout_commit"] == COMMIT
    assert report["original_qualification_source_commit"] == QUALIFIED_SOURCE
    assert report["original_qualification_kind"] == "local-qualified-5"
    assert report["independent_same_producer_ci_run"] == 49340737632
    assert set(report["source_files"]) == set(BLOBS)
    inputs = {}
    for name, row in report["source_files"].items():
        assert row["git_blob"] == BLOBS[name]
        assert Path(row["saved"]["path"]).resolve() == path.parent / "archive-inputs" / name
        raw = native.checked_bytes(row["original"])
        assert raw == native.checked_bytes(row["saved"])
        assert git_blob(raw) == BLOBS[name]
        inputs[name] = raw
    archive = inputs[ARCHIVE_NAME]
    assert len(archive) == ARCHIVE_BYTES and sha(archive) == ARCHIVE_SHA256
    manifest = json.loads(inputs["archive-manifest.json"])
    files = manifest["files"]
    assert len(files) == report["original_files_reread"] == 664
    observed, total = {}, 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:xz") as bundle:
        for row in bundle:
            relative = PurePosixPath(row.name)
            assert row.isfile() and not relative.is_absolute() and ".." not in relative.parts
            assert str(relative) == row.name and row.name not in observed
            stream = bundle.extractfile(row)
            assert stream is not None
            data = stream.read()
            assert len(data) == row.size
            observed[row.name] = data
    assert len(observed) == report["archive_members_reread"] == 665
    assert set(observed) == set(files) | {report["inventory_member"]}
    assert observed[report["inventory_member"]] == inputs["archive-manifest.json"]
    for name, meta in files.items():
        data = observed[name]
        assert (len(data), sha(data)) == (meta["bytes"], meta["sha256"])
        total += len(data)
    assert total == report["original_bytes_reread"] == 13806655
    binding = json.loads(inputs["source-binding.json"])
    historical = json.loads(inputs["report.json"])
    assert observed["source-binding.json"] == inputs["source-binding.json"]
    assert observed["qualification/report.json"] == inputs["report.json"]
    entries = {r["path"]: r for r in binding["source_inputs"]}
    assert len(entries) == report["historical_source_inputs_reread"] == 66
    assert set(entries) == set(historical["source_inputs"])
    for name, row in entries.items():
        data = observed["qualification/inputs/" + name]
        assert (len(data), sha(data), git_blob(data)) == (row["bytes"], row["sha256"], row["git_blob"])
        assert (len(data), sha(data)) == (
            historical["source_inputs"][name]["bytes"], historical["source_inputs"][name]["sha256"])
    compiler = native.checked_bytes(report["compiler"])
    assert Path(report["compiler"]["path"]).resolve() == path.parent / "compiler-3"
    assert (len(compiler), sha(compiler)) == (native.COMPILER_BYTES, native.COMPILER_SHA256)
    assert all(observed["qualification/compiler-" + str(i)] == compiler for i in range(4))
    assert report["all_four_archived_compilers_byte_identical"] is True
    expected_current, expected_mapping = {}, {}
    for source in sorted(native.source_paths()):
        key = "project/" + str(source.relative_to(ROOT))
        archived_key = SOURCE_ALIASES.get(key, key)
        if archived_key in entries:
            assert source.read_bytes() == observed["qualification/inputs/" + archived_key]
            expected_current[key] = identity(source)
            expected_mapping[key] = archived_key
    assert expected_mapping["project/tools/check_hia_kernel_buffer_stack.py"] == \
        "project/tools/check_disk_init_boot_stack.py"
    assert report["current_shared_source_inputs"] == expected_current
    assert report["current_to_archived_source_inputs"] == expected_mapping
    legacy = ROOT / "tools/check_disk_init_boot_stack.py"
    assert sha(legacy.read_bytes()) == LEGACY_CHECKER_SHA256
    assert report["legacy_boot_stack_checker"] == identity(legacy)
    assert report["typed_stack_observer_relocated_byte_identically"] is True
    native.checked_bytes(report["git"])
    assert report["preparer"] == identity(Path(__file__))
    for name in ("compiler_invocations", "host_subject_calls", "guest_executions", "archived_subjects_executed"):
        assert report[name] == 0
    assert report["new_producer_qualification"] is False and report["runtime_qualified"] is False
    assert report["full_linux_acceptance"] == "HOLD"
    wanted = {"compiler-3", "report.json"} | {"archive-inputs/" + n for n in BLOBS}
    assert {str(p.relative_to(path.parent)) for p in path.parent.rglob("*") if p.is_file()} == wanted
    assert path.read_bytes() == before
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-checkout", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = prepare(args.release_checkout, args.output)
    verify_prepared(args.output.resolve() / "report.json")
    print(json.dumps(result, sort_keys=True))
