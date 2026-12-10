#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify every retained part/member and restore the original campaign bytes."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import lzma
from pathlib import Path, PurePosixPath
import stat
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
BLOCK = 1 << 20


def digest_file(path):
    digest, size = hashlib.sha256(), 0
    with Path(path).open("rb") as stream:
        while block := stream.read(BLOCK):
            digest.update(block)
            size += len(block)
    return size, digest.hexdigest()


def safe_destination(output, name):
    parts = PurePosixPath(name)
    assert not parts.is_absolute() and parts.parts and all(part not in ("", ".", "..") for part in parts.parts)
    return output.joinpath(*parts.parts)


def container_bytes(info):
    chunks = []
    for part in info["parts"]:
        path = HERE / part["path"]
        assert path.parent == HERE and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == (part["bytes"], part["sha256"])
        chunks.append(raw)
    raw = b"".join(chunks)
    assert (len(raw), hashlib.sha256(raw).hexdigest()) == (info["bytes"], info["sha256"])
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    summary = json.loads((HERE / "summary.json").read_bytes())
    assert digest_file(HERE / "artifact-index.json")[1] == summary["artifact_index_sha256"]
    manifest = json.loads((HERE / "artifact-index.json").read_bytes())["original_files"]
    seen = set()
    for info in summary["archives"]:
        raw = container_bytes(info)
        expected = {name for name, row in manifest.items() if row["retained_in"] == info["path"]}
        members = set()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz") as archive:
            for item in archive:
                assert item.isfile() and item.name in expected
                assert item.name not in members and item.name not in seen
                row = manifest[item.name]
                assert item.size == row["bytes"] and item.mode == int(row["mode"], 8)
                assert item.mode & ~0o777 == 0
                destination = safe_destination(output, item.name)
                destination.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(item) as source, destination.open("xb") as target:
                    while block := source.read(BLOCK):
                        target.write(block)
                destination.chmod(item.mode)
                assert digest_file(destination) == (row["bytes"], row["sha256"]), item.name
                members.add(item.name)
                seen.add(item.name)
        assert members == expected and len(members) == info["files"]
    recording = summary["recording"]
    raw = container_bytes(recording)
    assert recording["original_gzip_byte_identical_reconstruction"], (
        "Payload is retained, but this campaign did not demonstrate exact gzip reconstruction")
    name = "campaign/native-calls.bin.gz"
    row = manifest[name]
    destination = safe_destination(output, name)
    destination.parent.mkdir(parents=True, exist_ok=True)
    decoded_hash, decoded_bytes = hashlib.sha256(), 0
    with lzma.open(io.BytesIO(raw), "rb") as source, destination.open("xb") as container:
        with gzip.GzipFile(filename="", mode="wb", compresslevel=9, mtime=0,
                           fileobj=container) as target:
            while block := source.read(BLOCK):
                decoded_hash.update(block)
                decoded_bytes += len(block)
                target.write(block)
    destination.chmod(int(row["mode"], 8))
    assert (decoded_bytes, decoded_hash.hexdigest()) == (
        recording["payload_bytes"], recording["payload_sha256"])
    assert digest_file(destination) == (row["bytes"], row["sha256"]), (
        "Original gzip container was not reproduced with this zlib runtime",
        zlib.ZLIB_VERSION, zlib.ZLIB_RUNTIME_VERSION,
        recording["gzip_reconstruction"])
    seen.add(name)
    assert seen == set(manifest)
    for name, row in manifest.items():
        path = safe_destination(output, name)
        assert digest_file(path) == (row["bytes"], row["sha256"])
        assert oct(stat.S_IMODE(path.stat().st_mode)) == row["mode"]
    print(json.dumps(dict(status="PASS", restored_original_files=len(seen),
                         all_file_bytes_and_modes_match=True,
                         original_gzip_byte_identical=True,
                         decoded_recording_bytes=decoded_bytes,
                         decoded_recording_sha256=decoded_hash.hexdigest(),
                         zlib_version=zlib.ZLIB_VERSION,
                         zlib_runtime_version=zlib.ZLIB_RUNTIME_VERSION), sort_keys=True))


if __name__ == "__main__":
    main()
