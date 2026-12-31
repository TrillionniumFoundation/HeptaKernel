#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Restore one successful runtime105 CI checkpoint at its original paths.

GitHub selects the exact workflow run and artifact. The transport index is
checked against every archive member before creating the destination. Original
reports remain byte-for-byte unchanged; this is transport, not qualification.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import lzma
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
import urllib.request

if sys.flags.optimize or not __debug__:
    raise SystemExit("Checkpoint restoration requires assertions")

SCHEMA = "heptakernel.runtime105-ci-checkpoint-restoration.v1"
SELECTION_SCHEMA = SCHEMA + ".selection"
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
WORKFLOW = ".github/workflows/hia-production-kernel-entry-v3.yml"
MAX_MEMBERS = 200000
MAX_PAYLOAD_BYTES = 16 * 1024**3
MAX_ARCHIVE_BYTES = 4 * 1024**3
MAX_INDEX_BYTES = 128 * 1024**2
CHUNK = 1024**2
MAX_PATH_BYTES = 4096
CAPTURE_FIELDS = {
    "context.json": ("schema", "source_commit", "github", "workflow"),
    "entry/report.json": ("schema", "status", "mode", "native_objects", "output", "composition_report"),
    "entry/runtime105/report.json": ("output",),
    "entry/execution/report.json": ("output",),
    "entry/aggregate/report.json": ("output",),
    "qemu/report.json": ("output",),
}


def pairs(items):
    result = {}
    for key, value in items:
        assert key not in result, ("duplicate JSON key", key)
        result[key] = value
    return result


def finite_number(raw):
    value = float(raw)
    assert math.isfinite(value), "non-finite JSON number"
    return value


def invalid_constant(raw):
    raise ValueError("non-finite JSON constant: " + raw)


def parse(raw):
    return json.loads(raw, object_pairs_hook=pairs, parse_float=finite_number,
                      parse_constant=invalid_constant)


def positive(value):
    assert type(value) is int and value > 0
    return value


def safe(name):
    assert type(name) is str and name and "\\" not in name and "\0" not in name
    path = PurePosixPath(name)
    assert not path.is_absolute() and str(path) == name
    assert all(part not in ("", ".", "..") for part in path.parts)
    assert len(name.encode("utf-8")) <= MAX_PATH_BYTES
    assert all(len(part.encode("utf-8")) <= 255 for part in path.parts)
    return path


def regular(path, *, limit=None):
    path = Path(path)
    assert path.is_absolute() and path == path.resolve(strict=True)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        before = os.fstat(stream.fileno())
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        if limit is not None:
            assert before.st_size <= limit
        digest = hashlib.sha256()
        size = 0
        while block := stream.read(CHUNK):
            size += len(block)
            digest.update(block)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mode", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, key) == getattr(after, key) for key in fields)
    assert size == before.st_size
    return dict(path=str(path), bytes=size, sha256=digest.hexdigest(),
                mode=stat.S_IMODE(before.st_mode))


def read_json(path, *, limit=MAX_INDEX_BYTES):
    before = regular(path, limit=limit)
    raw = Path(path).read_bytes()
    assert len(raw) == before["bytes"] and hashlib.sha256(raw).hexdigest() == before["sha256"]
    assert regular(path, limit=limit) == before
    return parse(raw), before


def save(path, value):
    with Path(path).open("x") as stream:
        stream.write(json.dumps(value, sort_keys=True, indent=2) + "\n")


def select(run_id, run, artifacts):
    """Admit only the exact successful main-branch runtime105 workflow run."""
    positive(run_id)
    assert run["id"] == run_id and type(run["id"]) is int
    assert run["status"] == "completed" and run["conclusion"] == "success"
    assert run["path"] == WORKFLOW and run["head_branch"] == "main"
    assert run["event"] in ("push", "workflow_dispatch")
    assert run["repository"]["full_name"] == REPOSITORY
    assert run["head_repository"]["full_name"] == REPOSITORY
    assert re.fullmatch("[0-9a-f]{40}", run["head_sha"])
    attempt = positive(run["run_attempt"])
    root_name = f"production-kernel-entry-v3-{run_id}-{attempt}"
    artifact_name = f"production-kernel-entry-v3-qualified-checkpoint-{run_id}-{attempt}"
    rows = artifacts["artifacts"]
    assert type(rows) is list and type(artifacts["total_count"]) is int
    assert artifacts["total_count"] == len(rows) <= 100, "complete artifact page required"
    assert len({positive(row["id"]) for row in rows}) == len(rows), "duplicate artifact ID"
    matches = [row for row in rows if row["name"] == artifact_name]
    assert len(matches) == 1
    row = matches[0]
    assert row["expired"] is False and positive(row["id"])
    assert 0 < positive(row["size_in_bytes"]) <= MAX_ARCHIVE_BYTES + MAX_INDEX_BYTES
    assert positive(row["workflow_run"]["id"]) == run_id
    assert row["workflow_run"]["head_sha"] == run["head_sha"]
    return dict(schema=SELECTION_SCHEMA, status="SELECTED", repository=REPOSITORY,
                run_id=run_id, run_attempt=attempt, source_commit=run["head_sha"],
                workflow=WORKFLOW, artifact_id=row["id"], artifact_name=artifact_name,
                artifact_size_in_bytes=row["size_in_bytes"], original_root_name=root_name,
                archive_name=root_name + ".qualified-checkpoint.tar.xz",
                original_reports_rewritten=False, new_guest_executions=0,
                runtime_qualified=False, full_linux_acceptance="HOLD")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise AssertionError("GitHub metadata request unexpectedly redirected")


def github_json(suffix, token):
    assert suffix.startswith("actions/runs/") and ".." not in suffix
    request = urllib.request.Request(
        "https://api.github.com/repos/" + REPOSITORY + "/" + suffix,
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "HeptaKernel-runtime107-ci"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=60) as response:
        assert response.status == 200
        raw = response.read(8 * CHUNK + 1)
        assert len(raw) <= 8 * CHUNK
    return parse(raw)


def collect(run_id, output):
    assert os.environ["GITHUB_REPOSITORY"] == REPOSITORY
    positive(run_id)
    output = Path(output)
    assert output.is_absolute() and output == output.resolve() and not os.path.lexists(output)
    token = os.environ["GITHUB_TOKEN"]
    assert token
    run = github_json(f"actions/runs/{run_id}", token)
    artifacts = github_json(f"actions/runs/{run_id}/artifacts?per_page=100", token)
    result = select(run_id, run, artifacts)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    save(output / "run.json", run)
    save(output / "artifacts.json", artifacts)
    save(output / "report.json", result)
    return result


def validate_index(index, archive, selection):
    assert index["schema"] == "heptakernel.production-entry-ci-archive.v3"
    assert index["status"] == "ARCHIVE_READBACK_PASS" and index["archive_phase"] == "qualified-checkpoint"
    assert index["archive"] == selection["archive_name"] == archive.name
    observed = regular(archive, limit=MAX_ARCHIVE_BYTES)
    assert type(index["bytes"]) is int and index["bytes"] == observed["bytes"]
    assert index["sha256"] == observed["sha256"]
    assert type(index["root_mode"]) is int and index["root_mode"] == 0o700
    rows = index["files"]
    assert type(rows) is dict and 0 < len(rows) <= MAX_MEMBERS
    assert type(index["members"]) is int and index["members"] == len(rows)
    total = 0
    for name, row in rows.items():
        path = safe(name)
        assert type(row) is dict and row["kind"] in ("file", "directory")
        assert type(row["mode"]) is int and 0 <= row["mode"] <= 0o777
        if row["kind"] == "directory":
            assert set(row) == {"kind", "mode"}
        else:
            assert set(row) == {"kind", "mode", "bytes", "sha256"}
            assert type(row["bytes"]) is int and 0 <= row["bytes"] <= MAX_PAYLOAD_BYTES
            assert re.fullmatch("[0-9a-f]{64}", row["sha256"])
            total += row["bytes"]
        for parent in path.parents:
            if str(parent) != ".":
                assert str(parent) in rows and rows[str(parent)]["kind"] == "directory"
    assert 0 < total <= MAX_PAYLOAD_BYTES
    assert all(name in rows and rows[name]["kind"] == "file" for name in
               (*CAPTURE_FIELDS, "workflow-source.yml"))
    assert all(rows[name]["bytes"] <= MAX_INDEX_BYTES for name in CAPTURE_FIELDS)
    return observed


class XZReader:
    """Bounded, single-stream XZ decoding with complete trailer verification."""
    def __init__(self, path, limit):
        self.name = str(path)
        self.raw = Path(path).open("rb")
        self.decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        self.limit = limit
        self.decoded = self.position = self.at = 0
        self.buffer = b""
        self.last = b""
        self.finished = False

    def __enter__(self):
        return self

    def __exit__(self, *error):
        self.raw.close()

    def tell(self):
        return self.position

    def read(self, size):
        assert type(size) is int and 0 <= size <= CHUNK, "oversized archive metadata read"
        while len(self.buffer) - self.at < size and not self.finished:
            block = self.raw.read(CHUNK) if self.decoder.needs_input else b""
            if not block and self.decoder.needs_input:
                raise EOFError("incomplete XZ stream")
            decoded = self.decoder.decompress(block, max_length=CHUNK)
            self.decoded += len(decoded)
            assert self.decoded <= self.limit, "decompressed archive exceeds indexed payload bounds"
            self.buffer = self.buffer[self.at:] + decoded
            self.at = 0
            if self.decoder.eof:
                assert not self.decoder.unused_data and self.raw.read(1) == b"", "trailing compressed data"
                self.finished = True
        count = min(size, len(self.buffer) - self.at)
        result = self.buffer[self.at:self.at + count]
        self.at += count
        self.position += count
        self.last = result
        return result

    def seek(self, offset, whence=0):
        assert whence == 0 and type(offset) is int and self.position <= offset <= self.limit
        while self.position < offset:
            assert self.read(min(CHUNK, offset - self.position)), "incomplete tar member"
        return self.position

    def finish(self):
        # TarFile may silently stop at an invalid later header. Require its
        # actual stopping header to be the first all-zero end marker.
        assert self.last == bytes(tarfile.BLOCKSIZE), "missing tar end marker"
        trailing = 0
        while block := self.read(CHUNK):
            assert not any(block), "unindexed data after tar end marker"
            trailing += len(block)
        assert trailing >= tarfile.BLOCKSIZE, "missing second tar end marker"
        assert self.finished and self.position % tarfile.BLOCKSIZE == 0


def archive_metadata(captured, rows, selected, run, destination):
    """Check provenance and original paths before publishing any archive byte."""
    assert set(captured) == set(CAPTURE_FIELDS)
    context = captured["context.json"]
    assert context["schema"] == "heptakernel.production-entry-ci-context.v3"
    assert context["source_commit"] == selected["source_commit"]
    assert context["github"]["GITHUB_SHA"] == selected["source_commit"]
    assert context["github"]["GITHUB_EVENT_NAME"] == run["event"]
    assert context["github"]["GITHUB_RUN_ID"] == str(selected["run_id"])
    assert context["github"]["GITHUB_RUN_ATTEMPT"] == str(selected["run_attempt"])
    workflow = context["workflow"]
    workflow_path = PurePosixPath(workflow["path"])
    assert workflow_path.is_absolute() and str(workflow_path) == workflow["path"]
    assert ".." not in workflow_path.parts
    assert workflow_path.parts[-3:] == PurePosixPath(WORKFLOW).parts
    archived = rows["workflow-source.yml"]
    assert type(workflow["bytes"]) is int and workflow["bytes"] == archived["bytes"]
    assert workflow["sha256"] == archived["sha256"]
    for name in CAPTURE_FIELDS:
        if name != "context.json":
            assert captured[name]["output"] == str(destination / PurePosixPath(name).parent), \
                "original absolute paths must match"
    entry = captured["entry/report.json"]
    assert entry["schema"] == "heptakernel.production-kernel-entry.v3"
    assert entry["status"] == "BUILT" and entry["mode"] == "fresh" and entry["native_objects"] == 105
    composition = rows["entry/runtime105/report.json"]
    assert entry["composition_report"] == dict(path=str(destination / "entry/runtime105/report.json"),
        bytes=composition["bytes"], sha256=composition["sha256"])


def visit_archive(archive_path, rows, consume=None, *, captured=None):
    """Streaming validation avoids loading the complete decompressed archive."""
    observed = set()
    byte_count = 0
    payload = sum(((row["bytes"] + 511) // 512) * 512
                  for row in rows.values() if row["kind"] == "file")
    limit = payload + len(rows) * (2 * MAX_PATH_BYTES + 1024) + tarfile.RECORDSIZE
    with XZReader(archive_path, limit) as decoded, tarfile.open(fileobj=decoded, mode="r:") as archive:
        for member in archive:
            safe(member.name)
            assert member.name in rows and member.name not in observed
            row = rows[member.name]
            assert member.mode == row["mode"] and not member.linkname and not member.issparse()
            if row["kind"] == "directory":
                assert member.type == tarfile.DIRTYPE and member.size == 0
                if consume is not None:
                    consume(member.name, row, None)
            else:
                assert member.type == tarfile.REGTYPE and member.size == row["bytes"]
                stream = archive.extractfile(member)
                assert stream is not None
                if consume is None:
                    digest = hashlib.sha256()
                    count = 0
                    parts = [] if captured is not None and member.name in CAPTURE_FIELDS else None
                    while block := stream.read(CHUNK):
                        count += len(block)
                        digest.update(block)
                        if parts is not None:
                            parts.append(block)
                    assert count == row["bytes"] and digest.hexdigest() == row["sha256"]
                    if parts is not None:
                        data = parse(b"".join(parts))
                        assert type(data) is dict
                        captured[member.name] = {name: data[name] for name in CAPTURE_FIELDS[member.name]}
                else:
                    consume(member.name, row, stream)
                byte_count += member.size
            observed.add(member.name)
        decoded.finish()
    assert observed == set(rows)
    return dict(members=len(observed), bytes=byte_count)


def tree_snapshot(root, rows):
    assert root.is_dir() and root == root.resolve(strict=True)
    observed = set()
    for path in root.rglob("*"):
        name = path.relative_to(root).as_posix()
        assert name in rows and name not in observed
        row = rows[name]
        info = path.lstat()
        assert stat.S_IMODE(info.st_mode) == row["mode"]
        if row["kind"] == "directory":
            assert stat.S_ISDIR(info.st_mode) and path == path.resolve(strict=True)
        else:
            actual = regular(path)
            assert {key: actual[key] for key in ("bytes", "sha256", "mode")} == {
                key: row[key] for key in ("bytes", "sha256", "mode")}
        observed.add(name)
    assert observed == set(rows)


def restore(metadata, download, destination, output):
    metadata, download, destination, output = map(Path, (metadata, download, destination, output))
    selected, selected_identity = read_json(metadata / "report.json")
    run, run_identity = read_json(metadata / "run.json")
    artifacts, artifacts_identity = read_json(metadata / "artifacts.json")
    assert selected == select(selected["run_id"], run, artifacts)
    assert download.is_absolute() and download == download.resolve(strict=True)
    archive = download / selected["archive_name"]
    index_path = archive.with_name(archive.name + ".index.json")
    assert {path.name for path in download.iterdir()} == {archive.name, index_path.name}
    index, index_identity = read_json(index_path)
    before = validate_index(index, archive, selected)
    for path in (destination, output):
        assert path.is_absolute() and path == path.resolve() and not os.path.lexists(path)
        assert path.parent.is_dir() and path.parent == path.parent.resolve(strict=True)
    roots = (download, metadata, destination, output, Path(__file__).resolve().parents[1])
    for i, left in enumerate(roots):
        for right in roots[i + 1:]:
            assert not left.is_relative_to(right) and not right.is_relative_to(left), "overlapping roots"
    assert destination.name == selected["original_root_name"]
    # No destination exists until the complete archive has passed validation.
    captured = {}
    summary = visit_archive(archive, index["files"], captured=captured)
    archive_metadata(captured, index["files"], selected, run, destination)
    assert regular(archive) == before and regular(index_path) == index_identity
    destination.mkdir(mode=0o700, exist_ok=False)
    root_fd = os.open(destination, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

    def write(name, row, stream):
        current = os.dup(root_fd)
        try:
            parts = safe(name).parts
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
                digest = hashlib.sha256()
                count = 0
                with os.fdopen(fd, "wb") as sink:
                    while block := stream.read(CHUNK):
                        count += len(block)
                        digest.update(block)
                        sink.write(block)
                    assert count == row["bytes"] and digest.hexdigest() == row["sha256"]
                    sink.flush()
                    os.fchmod(sink.fileno(), row["mode"])
        finally:
            os.close(current)

    try:
        assert visit_archive(archive, index["files"], write) == summary
    finally:
        os.close(root_fd)
    directories = [name for name, row in index["files"].items() if row["kind"] == "directory"]
    for name in sorted(directories, key=lambda value: len(safe(value).parts), reverse=True):
        (destination / name).chmod(index["files"][name]["mode"])
    tree_snapshot(destination, index["files"])
    assert stat.S_IMODE(destination.stat().st_mode) == index["root_mode"]
    assert regular(archive) == before and regular(index_path) == index_identity
    assert regular(metadata / "report.json") == selected_identity
    assert regular(metadata / "run.json") == run_identity
    assert regular(metadata / "artifacts.json") == artifacts_identity
    context, _ = read_json(destination / "context.json")
    assert context["source_commit"] == selected["source_commit"]
    assert context["github"]["GITHUB_RUN_ID"] == str(selected["run_id"])
    assert context["github"]["GITHUB_RUN_ATTEMPT"] == str(selected["run_attempt"])
    entry, _ = read_json(destination / "entry/report.json")
    assert entry["schema"] == "heptakernel.production-kernel-entry.v3"
    assert entry["status"] == "BUILT" and entry["mode"] == "fresh" and entry["native_objects"] == 105
    assert entry["output"] == str(destination / "entry"), "original absolute paths must match"
    expected_report = destination / "entry/runtime105/report.json"
    actual = regular(expected_report)
    assert entry["composition_report"] == {key: actual[key] for key in ("path", "bytes", "sha256")}
    result = dict(schema=SCHEMA, status="RESTORED", selection=selected,
                  original_root=str(destination), archive=before, index=index_identity,
                  metadata={"selection": selected_identity, "run": run_identity, "artifacts": artifacts_identity},
                  payload=summary, all_archive_members_reverified=True,
                  complete_xz_stream_and_tar_end_reverified=True,
                  archive_metadata_validated_before_publication=True,
                  all_restored_bytes_sizes_modes_reverified=True, original_paths_preserved=True,
                  original_reports_rewritten=False, new_guest_executions=0,
                  runtime_qualified=False, full_linux_acceptance="HOLD")
    output.mkdir(mode=0o700, exist_ok=False)
    save(output / "report.json", result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--select-run", type=int)
    modes.add_argument("--restore", action="store_true")
    parser.add_argument("--metadata", type=Path)
    parser.add_argument("--download", type=Path)
    parser.add_argument("--destination", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "use python3 -I -S -B"
    if args.select_run is not None:
        assert args.metadata is args.download is args.destination is None
        result = collect(args.select_run, args.output)
        if "GITHUB_OUTPUT" in os.environ:
            with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
                for key in ("run_id", "artifact_id", "artifact_name", "original_root_name", "archive_name"):
                    value = str(result[key])
                    assert "\n" not in value and "\r" not in value
                    stream.write(f"{key}={value}\n")
    else:
        assert all(value is not None for value in (args.metadata, args.download, args.destination))
        result = restore(args.metadata, args.download, args.destination, args.output)
    print(json.dumps({key: value for key, value in result.items() if key not in ("metadata",)}, sort_keys=True))


if __name__ == "__main__":
    main()
