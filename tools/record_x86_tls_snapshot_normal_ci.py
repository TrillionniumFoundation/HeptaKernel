#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reread a completed normal TLS snapshot campaign and bind its CI sources."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("TLS snapshot CI receipt requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import x86_tls_snapshot_build_support as native
import test_x86_tls_snapshot_normal as normal
import prepare_x86_tls_snapshot_compiler as producer

WORKFLOW = ROOT / ".github/workflows/native-x86-tls-snapshot-normal.yml"


def record(prepared_path, native_path, normal_path, environment, output):
    prepared_path, native_path, normal_path = (
        Path(p).resolve() for p in (prepared_path, native_path, normal_path))
    environment, output = Path(environment).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    before = {str(p): native.identity(p) for p in (prepared_path, native_path, normal_path)}
    prepared = producer.verify_prepared(prepared_path)
    component = native.verify(native_path)
    observed = normal.verify(normal_path)
    assert component["compiler"] == prepared["compiler"]
    assert observed["native_report"] == native.identity(native_path)
    assert observed["standalone_stack"] == component["standalone_stack"]
    assert component["native_compiler_invocations"] == 2
    assert observed["guest_executions"] == 2
    totals = observed["totals"]
    configurations = len(normal.configurations(observed["image_binding"]["symbols"]))
    entries = configurations * len(normal.LENGTHS) * len(normal.MACHINES)
    accepted = configurations * normal.LENGTHS.count(32) * len(normal.MACHINES)
    assert totals["entries"] == entries == 128
    assert totals["successful_snapshots"] == accepted == 32
    assert totals["shape_refusals"] == entries - accepted == 96
    assert totals["repeated_successes_same_allocation"] == configurations * len(normal.MACHINES) == 16
    assert totals["complete_root_bytes_compared"] == entries * 128 == 16384
    assert totals["complete_guard_bytes_compared"] == entries * 128 == 16384
    assert totals["observed_hardware_states"] == entries * 2 == 256
    assert component["standalone_stack"]["required_stack_bytes"] == 10240
    assert observed["guest_stack"]["required_stack_bytes"] == 10384
    assert observed["guest_stack"]["maximum_with_main_return_bytes"] == 2096
    assert observed["guest_stack"]["fixed_stack_bytes"] == 65536
    assert all(row["observations"]["complete_loaded_subject_text_unchanged"]
               for row in observed["cases"])
    git = Path(shutil.which("git") or "").resolve()
    assert git.is_file()
    head = subprocess.check_output([str(git), "-C", str(ROOT), "rev-parse", "HEAD"],
                                   text=True).strip()
    expected = os.environ.get("GITHUB_SHA")
    assert expected and head == expected
    status = subprocess.check_output([str(git), "-C", str(ROOT), "status", "--porcelain",
                                      "--untracked-files=normal", "-z"])
    (output / "git-status.bin").write_bytes(status)
    if status:
        print("TLS_SNAPSHOT_UNEXPECTED_GIT_STATUS", repr(status), file=sys.stderr)
    assert status == b""
    paths = normal.source_paths() | producer.source_paths() | {
        Path(__file__).resolve(), Path(producer.__file__).resolve(), WORKFLOW}
    sources = {}
    for path in sorted(paths):
        relative = str(path.relative_to(ROOT))
        data = path.read_bytes()
        blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        actual_blob = subprocess.check_output([str(git), "-C", str(ROOT), "rev-parse",
                                               "HEAD:" + relative], text=True).strip()
        assert actual_blob == blob
        saved = output / "inputs" / relative
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(data)
        assert saved.read_bytes() == data
        sources[relative] = dict(original=native.identity(path), saved=native.identity(saved), git_blob=blob)
    environments = {str(p.relative_to(environment)): native.identity(p)
                    for p in sorted(environment.rglob("*")) if p.is_file()}
    assert set(environments) == {
        "source-commit.txt", "qemu-version.txt", "qemu-sha256.txt", "packages.txt"}
    assert Path(environments["source-commit.txt"]["path"]).read_text().strip() == head
    assert normal.QEMU_SHA256 in Path(environments["qemu-sha256.txt"]["path"]).read_text()
    assert "10.0.13" in Path(environments["qemu-version.txt"]["path"]).read_text()
    inventories = {}
    for name, directory in (("producer", prepared_path.parent), ("native", native_path.parent),
                            ("normal", normal_path.parent), ("environment", environment)):
        rows = {str(p.relative_to(directory)): native.identity(p)
                for p in sorted(directory.rglob("*")) if p.is_file()}
        assert rows
        for row in rows.values():
            native.checked_bytes(row)
        inventories[name] = rows
    assert {str(p): native.identity(p) for p in (prepared_path, native_path, normal_path)} == before
    for relative, row in sources.items():
        assert native.identity(ROOT / relative) == row["original"]
        assert native.checked_bytes(row["saved"]) == native.checked_bytes(row["original"])
    assert subprocess.check_output([str(git), "-C", str(ROOT), "status", "--porcelain",
                                    "--untracked-files=normal", "-z"]) == b""
    receipt = dict(
        schema="heptakernel.x86-tls-snapshot-normal-ci.v1", status="PASS",
        source_commit=head, strict_git_status_empty=True,
        prepared_producer=native.identity(prepared_path),
        native_report=native.identity(native_path), normal_report=native.identity(normal_path),
        original_qualification_source_commit=producer.QUALIFIED_SOURCE,
        producer_archive_commit=producer.COMMIT, producer_archive_sha256=producer.ARCHIVE_SHA256,
        producer_archive_members_reread=prepared["archive_members_reread"],
        typed_stack_observer_relocated_byte_identically=prepared["typed_stack_observer_relocated_byte_identically"],
        archived_source_mapping=prepared["current_to_archived_source_inputs"],
        legacy_boot_stack_checker=prepared["legacy_boot_stack_checker"],
        producer=prepared["compiler"], producer_qualification_reexecuted=False,
        historical_ordinary_calls_in_original_producer_qualification=745,
        new_native_compiler_invocations=2,
        original_object_sha256=native.OBJECT_SHA256,
        original_text_sha256=native.TEXT_SHA256, original_text_bytes=native.TEXT_BYTES,
        subject_objects=1, abi_records=1, external_relocations=0, imports=0, contract=7,
        standalone_stack=component["standalone_stack"],
        normal_fixture_stack=observed["guest_stack"],
        guest_executions=observed["guest_executions"], totals=totals,
        privileged_guest_subject_entries=entries,
        source_inputs=sources, source_inputs_reread=len(sources),
        complete_retained_inventories=inventories,
        artifact_files_reread=sum(len(rows) for rows in inventories.values()),
        tools=dict(git=native.identity(git), python=native.identity(Path(sys.executable))),
        qemu=observed["qemu"], additional_subject_calls_during_receipt=0,
        **normal.SCOPE)
    native.write_json(output / "receipt.json", receipt)
    assert json.loads((output / "receipt.json").read_bytes()) == receipt
    print("TLS_SNAPSHOT_NORMAL_CI_RECEIPT_BEGIN")
    print(json.dumps(receipt, sort_keys=True))
    print("TLS_SNAPSHOT_NORMAL_CI_RECEIPT_END")
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--producer-report", type=Path, required=True)
    parser.add_argument("--native-report", type=Path, required=True)
    parser.add_argument("--normal-report", type=Path, required=True)
    parser.add_argument("--environment", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    record(args.producer_report, args.native_report, args.normal_report,
           args.environment, args.output)
