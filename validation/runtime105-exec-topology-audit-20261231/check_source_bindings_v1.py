#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check saved topology source bytes against independently fetched Git identities.

This reads JSON and hashes byte strings. It executes no saved source, HIA,
compiler, generated subject, guest, or remote-host source-freeze script.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

SNAPSHOT_BLOB = "c3b74821586ad8b1bdfd0a15c51430e6c00793ca"
BINDINGS_BLOB = "30da5dbbc8baa503e5cc0d6589522a40ed837dec"


def blob_id(raw: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def need(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def inspect(snapshots: Path, bindings: Path) -> dict:
    snapshot_bytes = snapshots.read_bytes()
    bindings_bytes = bindings.read_bytes()
    need(blob_id(snapshot_bytes) == SNAPSHOT_BLOB, "Complete saved snapshot differs")
    need(blob_id(bindings_bytes) == BINDINGS_BLOB, "Independent Git binding input differs")
    saved = json.loads(snapshot_bytes)
    fetched = json.loads(bindings_bytes)
    need(saved["schema"] == "heptakernel.runtime105-topology-selected-source-snapshots.v1",
         "Saved source schema differs")
    need(saved["source_input_match_automation_executed"] is False,
         "Original source-freeze execution history changed")
    need(saved["contains_subject_execution"] is False, "Unexpected subject execution marker")
    need(len(saved["files"]) == len(fetched) == 19, "Exact nineteen-source inventory required")
    original = {row["path"]: row for row in saved["files"]}
    identities = {row["path"]: row for row in fetched}
    need(len(original) == len(identities) == 19 and original.keys() == identities.keys(),
         "Duplicate or mismatched source paths")
    rows = []
    for path, row in original.items():
        binding = identities[path]
        raw = row["content"].encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        git_blob = blob_id(raw)
        need(row["source_commit"] == binding["source_commit"], "Immutable source ref differs: " + path)
        need(binding["complete_source_content_equal"] is True, "Incomplete direct Git readback: " + path)
        need(git_blob == binding["git_blob"], "Complete Git blob differs: " + path)
        reported = "bytes_reported" in row or "sha256_reported" in row
        if reported:
            need(len(raw) == row["bytes_reported"] and digest == row["sha256_reported"],
                 "Original host-reported complete byte identity differs: " + path)
        if "git_blob" in row:
            need(git_blob == row["git_blob"], "Original Git snapshot identity differs: " + path)
        rows.append(dict(path=path, source_commit=binding["source_commit"],
                         bytes=len(raw), sha256=digest, git_blob=git_blob,
                         direct_git_full_content_comparison=True,
                         original_reported_size_sha256_checked=reported))
    return dict(
        schema="heptakernel.runtime105-topology-independent-source-binding-readback.v1",
        status="PASS",
        scope="Saved source bytes and their immutable Git identities only",
        snapshot=dict(git_blob=SNAPSHOT_BLOB, bytes=len(snapshot_bytes),
                      sha256=hashlib.sha256(snapshot_bytes).hexdigest()),
        bindings=dict(git_blob=BINDINGS_BLOB, bytes=len(bindings_bytes),
                      sha256=hashlib.sha256(bindings_bytes).hexdigest()),
        source_files=len(rows), total_source_bytes=sum(row["bytes"] for row in rows),
        original_host_size_sha256_checks=sum(row["original_reported_size_sha256_checked"] for row in rows),
        all_complete_source_contents_match_immutable_git=True,
        original_host_freeze_script_executed=False,
        original_host_full_audit_and_binary_windows_retrieved=False,
        source_implementations_executed=0, compiler_invocations=0,
        generated_subject_executions=0, guest_executions=0, files=rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshots", required=True, type=Path)
    parser.add_argument("--bindings", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = inspect(args.snapshots, args.bindings)
    raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    with args.output.open("xb") as stream:
        stream.write(raw)
    print(json.dumps(dict(status=report["status"], source_files=report["source_files"],
                          total_source_bytes=report["total_source_bytes"],
                          original_host_size_sha256_checks=report["original_host_size_sha256_checks"],
                          output_bytes=len(raw), output_sha256=hashlib.sha256(raw).hexdigest(),
                          generated_subject_executions=0, guest_executions=0), sort_keys=True))


if __name__ == "__main__":
    main()
