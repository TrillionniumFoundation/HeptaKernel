#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore every logical file from a content-deduplicated evidence capsule.

This is a data-only operation. It preserves each recorded file's relative
path, bytes, mode, and embedded absolute paths; it does not relocate reports
or claim to reconstruct the original tar container's bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Lossless capsule restoration requires assertions")

SCHEMA = "heptakernel.lossless-content-capsule.v1"
REPORT_SCHEMA = "heptakernel.lossless-content-capsule-restoration.v1"
DIGEST = re.compile(r"[0-9a-f]{64}")
CHUNK = 1024 * 1024


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    digest = hashlib.sha256()
    length = 0
    with path.open("rb") as stream:
        while raw := stream.read(CHUNK):
            digest.update(raw)
            length += len(raw)
    return dict(path=str(path), bytes=length, sha256=digest.hexdigest())


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        assert key not in result, ("duplicate JSON key", key)
        result[key] = value
    return result


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def relative_name(name):
    assert type(name) is str and name and "\0" not in name and "\\" not in name
    path = PurePosixPath(name)
    assert path.parts and not path.is_absolute() and str(path) == name
    assert all(part not in ("", ".", "..") for part in path.parts)
    return path


def read_member(stream, member, name, limit):
    assert member is not None and member.name == name
    assert member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.issparse()
    assert not member.linkname
    assert type(member.size) is int and 0 <= member.size <= limit
    source = stream.extractfile(member)
    assert source is not None
    raw = source.read(limit + 1)
    assert len(raw) == member.size
    return raw


def validate_manifest(capsule, source_raw):
    assert type(capsule) is dict and capsule["schema"] == SCHEMA
    wanted = capsule["source_manifest"]
    assert set(wanted) == {"member", "bytes", "sha256"}
    assert wanted["member"] == "source-manifest.json"
    assert type(wanted["bytes"]) is int and wanted["bytes"] == len(source_raw)
    assert wanted["sha256"] == sha(source_raw)
    source = parse_json(source_raw)
    assert source["schema"] == "heptakernel.runtime101-fresh-build-capsule.v1"
    assert source["status"] == "PACKAGED"
    assert source["archive"] == capsule["original_archive"]
    entries = source["entries"]
    assert type(entries) is dict and entries
    assert source["members"] == capsule["logical_members"] == len(entries)
    names = set(entries)
    unique = {}
    for name, row in entries.items():
        path = relative_name(name)
        assert not any(str(parent) in names for parent in path.parents), name
        assert type(row) is dict and set(row) == {"bytes", "mode", "sha256"}
        assert type(row["bytes"]) is int and row["bytes"] >= 0
        assert type(row["mode"]) is int and 0 <= row["mode"] <= 0o777
        digest = row["sha256"]
        assert type(digest) is str and DIGEST.fullmatch(digest)
        assert unique.setdefault(digest, row["bytes"]) == row["bytes"]
    logical_bytes = sum(row["bytes"] for row in entries.values())
    assert source["uncompressed_file_bytes"] == capsule["logical_file_bytes"] == logical_bytes
    assert capsule["unique_payloads"] == len(unique)
    assert capsule["unique_payload_bytes"] == sum(unique.values())
    assert capsule["blobs"] == {digest: dict(bytes=size) for digest, size in sorted(unique.items())}
    assert capsule["original_file_modes_preserved"] is True
    assert capsule["original_report_bytes_and_absolute_paths_preserved"] is True
    return source, entries, unique


def verify_restored(output, entries):
    names = set()
    file_bytes = 0
    for path in output.rglob("*"):
        assert not path.is_symlink(), path
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        assert stat.S_ISREG(mode) and path.stat().st_nlink == 1, path
        name = path.relative_to(output).as_posix()
        assert name in entries and name not in names
        names.add(name)
        row = entries[name]
        assert stat.S_IMODE(mode) == row["mode"], (name, "mode")
        found = identity(path)
        assert (found["bytes"], found["sha256"]) == (row["bytes"], row["sha256"]), name
        file_bytes += found["bytes"]
    assert names == set(entries), "restored logical file set differs"
    return dict(files=len(names), file_bytes=file_bytes,
        every_file_size_mode_sha256_verified=True, independent_regular_files=True,
        exact_logical_file_set=True)


def restore(archive, expected_sha256, output, receipt):
    archive = Path(archive).resolve()
    requested_output = Path(output)
    requested_receipt = Path(receipt)
    assert not requested_output.is_symlink() and not requested_receipt.is_symlink()
    output, receipt = requested_output.resolve(), requested_receipt.resolve()
    assert type(expected_sha256) is str and DIGEST.fullmatch(expected_sha256)
    assert not output.exists() and not receipt.exists(), "fresh output and receipt required"
    assert output.parent.is_dir() and receipt.parent.is_dir()
    assert not receipt.is_relative_to(output)
    assert not archive.is_relative_to(output)
    before = identity(archive)
    assert before["sha256"] == expected_sha256, "capsule SHA256 mismatch"
    reader = identity(__file__)
    started = time.time_ns()
    with tarfile.open(archive, "r|xz") as stream:
        capsule_raw = read_member(stream, stream.next(), "capsule.json", CHUNK)
        capsule = parse_json(capsule_raw)
        source_raw = read_member(stream, stream.next(), "source-manifest.json", 64 * CHUNK)
        source, entries, unique = validate_manifest(capsule, source_raw)
        output.mkdir(mode=0o700, exist_ok=False)
        with tempfile.TemporaryDirectory(prefix="hia-capsule-blobs-", dir=output.parent) as temporary:
            blobs = Path(temporary)
            for digest, size in sorted(unique.items()):
                member = stream.next()
                assert member is not None and member.name == "blobs/" + digest
                assert member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.issparse()
                assert not member.linkname and member.size == size
                data = stream.extractfile(member)
                assert data is not None
                target = blobs / digest
                length, observed = 0, hashlib.sha256()
                with target.open("xb") as sink:
                    while raw := data.read(CHUNK):
                        length += len(raw)
                        assert length <= size
                        observed.update(raw)
                        sink.write(raw)
                assert length == size and observed.hexdigest() == digest
            assert stream.next() is None, "unexpected archive member"
            for name, row in sorted(entries.items()):
                target = output.joinpath(*relative_name(name).parts)
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                assert not target.exists()
                with (blobs / row["sha256"]).open("rb") as data, target.open("xb") as sink:
                    shutil.copyfileobj(data, sink, CHUNK)
                target.chmod(row["mode"])
            restored = verify_restored(output, entries)
    assert identity(archive) == before and identity(__file__) == reader
    report = dict(schema=REPORT_SCHEMA, status="RESTORED", archive=before,
        output=str(output), reader=reader, capsule_manifest_sha256=sha(capsule_raw),
        original_manifest_sha256=sha(source_raw), original_archive=source["archive"],
        original_runtime_report=source["runtime_report"], logical_members=len(entries),
        logical_file_bytes=sum(row["bytes"] for row in entries.values()),
        unique_payloads=len(unique), unique_payload_bytes=sum(unique.values()),
        restored=restored, original_report_bytes_and_absolute_paths_preserved=True,
        original_archive_container_bytes_reconstruction_claimed=False,
        restored_runtime_requalified=False, new_hia_compiler_invocations=0,
        new_native_subject_calls=0, new_guest_executions=0,
        started_unix_ns=started, finished_unix_ns=time.time_ns())
    with receipt.open("x", encoding="utf-8") as sink:
        sink.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return report


def forbid_execution(event, arguments):
    if event.startswith(("subprocess.", "os.exec", "os.spawn", "os.posix_spawn")) or event in (
            "os.system", "os.fork", "os.forkpty", "pty.spawn"):
        raise RuntimeError("Capsule restoration is data-only: " + event)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    sys.addaudithook(forbid_execution)
    report = restore(args.archive, args.sha256, args.output, args.receipt)
    print(json.dumps({key: report[key] for key in
        ("status", "output", "logical_members", "logical_file_bytes",
         "unique_payloads", "unique_payload_bytes", "restored")}, sort_keys=True))


if __name__ == "__main__":
    main()
