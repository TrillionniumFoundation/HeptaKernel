#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore byte-pinned failed runtime105 run 52903257961 for static diagnosis.

The successful-checkpoint admission remains unchanged. This separate command
accepts one anchored final archive whose original runtime105 status is FAIL.
It verifies the complete XZ/tar stream and every restored byte and mode.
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import restore_hia_runtime105_checkpoint_v1 as strict

DESTINATION = Path("/__w/_temp/production-kernel-entry-v3-52903257961-1")
ARCHIVE_SHA256 = "c400fa575aa699274792beaca8eae1600dea00cdb4b64b22a1cbd63b0de49ac3"
INDEX_SHA256 = "da2273664f835284a455bba342f7bf23bd94cda8d0b9c45090a1651defb38f74"
FAILED_SHA256 = "81edea85e80ff53891f0f9cd479b68cef2007784b3d78eb13b84f99aa3da8573"


def write_member(root_fd, name, row, stream):
    current = os.dup(root_fd)
    try:
        parts = strict.safe(name).parts
        parents = parts if row["kind"] == "directory" else parts[:-1]
        for part in parents:
            try:
                os.mkdir(part, 0o700, dir_fd=current)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            os.close(current)
            current = child
        if row["kind"] == "file":
            fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=current)
            digest, count = hashlib.sha256(), 0
            with os.fdopen(fd, "wb") as sink:
                while block := stream.read(strict.CHUNK):
                    count += len(block)
                    digest.update(block)
                    sink.write(block)
                assert (count, digest.hexdigest()) == (row["bytes"], row["sha256"])
                sink.flush()
                os.fchmod(sink.fileno(), row["mode"])
    finally:
        os.close(current)


def restore(archive, index_path, output, *, verify_existing=False):
    archive, index_path, output = map(lambda p: Path(p).resolve(), (archive, index_path, output))
    started = time.monotonic_ns()
    reader_identity = strict.regular(Path(__file__).resolve())
    assert not os.path.lexists(output) and not output.is_relative_to(DESTINATION)
    assert not archive.is_relative_to(DESTINATION) and not index_path.is_relative_to(DESTINATION)
    index, index_identity = strict.read_json(index_path)
    assert (index_identity["bytes"], index_identity["sha256"]) == (16694027, INDEX_SHA256)
    archive_identity = strict.regular(archive)
    assert (archive_identity["bytes"], archive_identity["sha256"]) == (53115668, ARCHIVE_SHA256)
    assert index["schema"] == "heptakernel.production-entry-ci-archive.v3"
    assert index["archive"] == archive.name and index["archive_phase"] == "final"
    assert index["status"] == "ARCHIVE_READBACK_PASS" and index["root_mode"] == 0o700
    assert (index["bytes"], index["sha256"]) == (archive_identity["bytes"], archive_identity["sha256"])
    rows = index["files"]
    assert index["members"] == len(rows) == 34214
    for name, row in rows.items():
        path = strict.safe(name)
        assert type(row["mode"]) is int and 0 <= row["mode"] <= 0o777
        assert row["kind"] in ("file", "directory")
        if row["kind"] == "file":
            assert set(row) == {"kind", "mode", "bytes", "sha256"}
            assert type(row["bytes"]) is int and 0 <= row["bytes"] <= strict.MAX_PAYLOAD_BYTES
            assert re.fullmatch("[0-9a-f]{64}", row["sha256"])
        else:
            assert set(row) == {"kind", "mode"}
        for parent in path.parents:
            if str(parent) != ".":
                assert rows[str(parent)]["kind"] == "directory"
    assert sum(row.get("bytes", 0) for row in rows.values()) == 1064088072
    if verify_existing:
        assert DESTINATION.is_dir() and DESTINATION == DESTINATION.resolve(strict=True)
    else:
        assert not os.path.lexists(DESTINATION)
    print("VALIDATING_COMPLETE_ARCHIVE", flush=True)
    summary = strict.visit_archive(archive, rows)
    assert summary == dict(members=34214, bytes=1064088072)
    assert strict.regular(archive) == archive_identity and strict.regular(index_path) == index_identity
    print("COMPLETE_ARCHIVE_VALIDATED", json.dumps(summary, sort_keys=True), flush=True)
    if not verify_existing:
        DESTINATION.parent.mkdir(parents=True, exist_ok=True)
        assert DESTINATION.parent == DESTINATION.parent.resolve(strict=True)
        DESTINATION.mkdir(mode=0o700, exist_ok=False)
        root_fd = os.open(DESTINATION, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            consume = lambda name, row, stream: write_member(root_fd, name, row, stream)
            assert strict.visit_archive(archive, rows, consume) == summary
        finally:
            os.close(root_fd)
        directories = (name for name, row in rows.items() if row["kind"] == "directory")
        for name in sorted(directories, key=lambda n: len(strict.safe(n).parts), reverse=True):
            (DESTINATION / name).chmod(rows[name]["mode"])
    strict.tree_snapshot(DESTINATION, rows)
    assert stat.S_IMODE(DESTINATION.stat().st_mode) == 0o700
    assert strict.regular(archive) == archive_identity and strict.regular(index_path) == index_identity
    context = json.loads((DESTINATION / "context.json").read_bytes())
    failed = json.loads((DESTINATION / "entry/runtime105/report.json").read_bytes())
    assert context["source_commit"] == "8bd1e280a7b1a701ca1186ce79c20a4be2b29b24"
    assert context["github"]["GITHUB_RUN_ID"] == "52903257961"
    assert context["github"]["GITHUB_RUN_ATTEMPT"] == "1"
    assert failed["status"] == "FAIL" and failed["output"] == str(DESTINATION / "entry/runtime105")
    assert failed["error"] == "AssertionError()" and "executable" not in failed and "proofs" not in failed
    assert failed["runtime_qualified"] is False and failed["full_linux_acceptance"] == "HOLD"
    assert len(failed["source_inputs"]) == 617
    assert strict.regular(DESTINATION / "entry/runtime105/report.json")["sha256"] == FAILED_SHA256
    assert strict.regular(Path(__file__).resolve()) == reader_identity
    result = dict(schema="heptakernel.runtime105-failed-diagnostic-restoration.v1",
                  status="DIAGNOSTIC_INPUTS_VERIFIED" if verify_existing else "DIAGNOSTIC_INPUTS_RESTORED",
                  diagnostic_reader=reader_identity, original_root=str(DESTINATION),
                  archive=archive_identity, index=index_identity, payload=summary,
                  source_commit=context["source_commit"],
                  strict_reader=strict.regular(Path(strict.__file__).resolve()),
                  all_archive_members_reverified=True, complete_xz_stream_and_tar_end_reverified=True,
                  all_restored_bytes_sizes_modes_reverified=True, original_reports_rewritten=False,
                  source_failed_status=failed["status"], new_hia_compilers=0, new_native_subject_calls=0,
                  new_guest_executions=0, runtime_qualified=False, full_linux_acceptance="HOLD",
                  elapsed_ns=time.monotonic_ns() - started)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    strict.save(output / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-existing", action="store_true")
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "use python3 -I -S -B"
    result = restore(args.archive, args.index, args.output, verify_existing=args.verify_existing)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
